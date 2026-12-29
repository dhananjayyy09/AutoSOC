# AutoSOC — Week 18 Daily Implementation Plan (Shreyash)
## Phase 5: Multi-Agent System | Days 120–123 Execution | Days 124–126 Advisory Only

- **Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Developer / Role:** Shreyash *(Frontend Engineering, TypeScript DTOs, Multi-Agent API Client, Investigation Dashboard UX, Accessibility, Responsive & Browser QA)*
- **Feature Branch:** `feature/shreyash/day120-123`
- **Verified Authoritative Baseline:** `develop` / `origin/develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de` (`merge: integrate Day 117-119 into develop`, tree identical to `integration/day117-119 @ 3806990` with reconciliation `aba6352`)
- **Cross-Developer Coordination Snapshot:**
  - DJ (`origin/feature/dj/day120-123 @ 6698994`, read-only inspected): published `Phase5_HTTP_API_Contract_Proposal.md`, `Phase5_Persistence_ADR.md`, `http_contracts.py`, and isolated unmounted `endpoints/agents.py` (`AGENTS_ROUTES_ENABLED=False` default; `main.app` keeps `DEFAULT_OPENAPI_PATHS=44`).
  - Pranjal: specialist contracts (`PROPOSED_SHARED_CONTRACT_V1`) & `handoff_security.py` on `develop @ 4cafedc` (no `feature/pranjal/day120-123` remote branch present at preflight).
- **Governance:** Zero backend route mounting, zero flag activation, zero SQL migrations, zero edits to `ChangeLog.md`/`Decisions.md`/`Flow.md`, zero Phase 6 features, zero autonomous containment/SOAR, zero Days 124–126 execution.

---

## 1. Week 18 Day-Wise Schedule

| Day | Classification | Objective | Key Deliverables & Verification | Status |
|---|---|---|---|---|
| **Day 120** | `ORIGINAL` | Frontend/backend contract reconciliation reviewing DJ's `Phase5_HTTP_API_Contract_Proposal.md` & `http_contracts.py` (flat `specialist_results[]`, `max_timeout_seconds`, non-null `error.code`, `200`/`202`/`207`, pagination, `X-Correlation-ID`, `admin` tenant policy, `_EXTENDED_FORBIDDEN_ACTION_KEYS`) | `docs/security/contracts/Phase5_Frontend_API_Compatibility.md`, `docs/security/weekly-plans/Week18_Shreyash_Daily_Plan.md`, updated `@provisional` DTO notes in `frontend/src/types/index.ts` | `COMPLETED` |
| **Day 121** | `ORIGINAL` | Harden `agents-api.ts` (extended forbidden action keys, duplicate `target_agents` & `MAX_HANDOFF_STEPS=6` cap, inline secret parity, strict pagination fail-closed validation, `200`/`202`/`207` semantics helper, safe `correlation_id` propagation on errors & responses) + dashboard UX (manual Previous/Next pagination reset on tenant/session switch, `Correlation ID` & `Retry-After` display in error banners) | `frontend/src/types/index.ts`, `frontend/src/lib/agents-api.ts`, `frontend/src/features/agents/agents-registry-panel.tsx`, `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx` | `COMPLETED` |
| **Day 122** | `ORIGINAL` | Comprehensive 15-scenario adversarial & contract QA suite + resolve low-RAM `5000ms` timeout on `day116:100` (flagged in Day 117–119 central report) | `frontend/src/__tests__/day120-122-phase5-contract-and-adversarial.test.tsx`, `frontend/src/__tests__/day116-multi-agent-security-a11y-tenant.test.tsx` (`15_000` ms timeout) | `COMPLETED` |
| **Day 123** | `ORIGINAL` | Full frontend regression (`tsc`, `lint`, focused Phase 5 Jest, full uncached Jest, default `:8000` `next build`) + unintercepted live staging Edge CDP E2E (`fetchInterceptionUsed=false`, reporting `UI resilience` vs `liveBackendInvestigationExecution: "BLOCKED"` honestly) + handover report | `docs/security/integration/day120-123_implementation_report.md` (Shreyash handover section; blocked backend dep: `UNMOUNTED-PHASE5-ROUTES-01`) | `COMPLETED_FRONTEND_HANDOVER_SUBMITTED` |
| **Days 124–126** | `ADVISORY-ONLY` *(Not Executed)* | Tri-party contract freeze & PO mounting decision, staging-only gated E2E if approved, full Week 18 integration checkpoint | Advisory subsection in `day120-123_implementation_report.md` | `PLANNED (NOT EXECUTED)` |

---

## 2. Host Environment Snapshot (Preflight `2026-12-29`)

- **Physical RAM:** `7,484.8 MB` total, **`725.0 MB` free** (`RAM-HOST-01` active; zero forced local LLM execution).
- **Microsoft Edge:** `159.0.4402.78`.
- **Ollama:** `INSTALLED_BUT_UNAVAILABLE` (CLI `0.40.21`, `:11434` timed out / stopped).
- **Qdrant:** `:6333` timed out / stopped on Shreyash workstation.

---

## 3. Non-Negotiable Constraints

- Do NOT modify `backend/`, DJ's branch, or Pranjal's branch.
- Do NOT mount Phase 5 routes or enable `AGENTS_ROUTES_ENABLED`.
- Do NOT fabricate live backend responses or report honest-`404` UI checks as live backend investigation execution.
- Preserve tenant-switch, logout, stale-response cancellation, RBAC, and storage/network hygiene safeguards.
