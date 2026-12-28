# Day 114 — Typed Agent API Client & Workflow Foundation (Shreyash)

- **Phase / Week:** Phase 5 — Multi-Agent System | Week 17 | Day 114
- **Branch:** `feature/shreyash/day113-116`
- **Commits:** `44b59c1`, `f39d63f` *(plus circular-import elimination in Day 116 closeout commit)*
- **Status:** `COMPLETED`

## 1. Scope Completed
1. Created modular [`frontend/src/lib/agents-api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/agents-api.ts) with a strictly one-way dependency on [`frontend/src/lib/api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts) (avoiding circular re-exports with `jest.requireActual("@/lib/api")` in legacy test suites):
   - Configurable `@provisional` endpoints (`AGENTS_REGISTRY_ENDPOINT_PROVISIONAL = "/api/v1/agents"`, `INVESTIGATIONS_ENDPOINT_PROVISIONAL = "/api/v1/investigations"`, `buildInvestigationDetailEndpointProvisional`) returning `{ supported: false, httpStatus: 404 | 501 }` honestly when DJ's backend routes are unmounted.
   - Strict client-side input validator (`validateInvestigationTaskSubmission`) enforcing canonical 6-agent allowlist, 1:1 agent-to-task verification, evidence reference syntax, credential rejection, forbidden-key rejection, and fail-closed rejection of high-impact containment/SOAR directives.
   - Strict fail-closed normalizers (`normalizeRegisteredAgentsResult`, `normalizeSpecialistTaskResult`, `normalizeMultiAgentInvestigationRecord`, `computePartialFailureSummary`, `classifyInvestigationOutcome`) locking `advisory_only === true` and `action_authorization_granted === false`, scrubbing secrets/stack traces/internal URLs, and never fabricating missing backend fields.
   - Distinct `401` (expired vs unauthenticated), `403` (RBAC denied without clearing session), `404`/`501` (unmounted), `422` (non-retryable validation/security rejection), `503` (retryable unavailable), and `504` (retryable timeout) classification.
2. Hardened [`frontend/src/features/auth/protected-route-guard.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/auth/protected-route-guard.tsx) to strip `investigationid`, `investigation_id`, `agentid`, and `agent_id` query parameters on explicit Sign Out.
3. Added [`frontend/src/__tests__/day113-114-agent-contracts-and-api.test.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day113-114-agent-contracts-and-api.test.ts).

## 2. Verification (`STATIC` + `MOCKED / FIXTURE`)
- `npx tsc --noEmit` -> Exit `0`
- `npm run lint` -> Exit `0`
- `npm test -- --runInBand src/__tests__/day113-114-agent-contracts-and-api.test.ts src/__tests__/features.test.ts` -> **`2/2` suites, `12/12` tests passed** (also verified inside full `94/94` / `678/678` uncached regression).
