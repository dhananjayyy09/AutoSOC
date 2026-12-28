# Day 113 — DJ Implementation Plan (`Phase 5 · Week 17`)

- **Objective:** Audit existing Phase 4 backend components (`app/llm`, `app/knowledge`, `app/auth`, `app/api`), establish the initial bounded multi-agent execution architecture, define shared orchestration contracts compatible with Pranjal and Shreyash, and formalize legal agent lifecycle transitions without modifying `backend/app/llm/` or protected governance files.
- **Dependencies:** Promoted `develop @ 12bb5aa` (containing `integration/day110-112 @ 131f519`); read-only inspection of Pranjal's `Phase5_Specialist_Agent_Coordination_Contract.md` and Shreyash's `agents-api.ts`.
- **Files to Inspect:** `backend/app/agents/__init__.py`, `backend/app/llm/provider_contract.py`, `backend/app/llm/schemas.py`, `backend/app/knowledge/contracts.py`, `backend/app/auth/rbac.py`.
- **Implementation Steps:**
  1. Reuse `validate_strict_tenant_id`, `scrub_llm_error_message`, and `LLMErrorCategoryEnum` via read-only imports.
  2. Create `backend/app/agents/contracts.py` defining canonical agent IDs (matching all 6 specialist IDs), task types, timeout ceilings, execution status enums, shared error categories, `AgentExecutionLimits`, `AgentTaskEnvelope`, `AgentResultEnvelope`, and `advisory_only=True` / `action_authorization_granted=False` locks.
  3. Create `backend/app/agents/lifecycle.py` defining legal state transitions (`pending → running → {completed, partial_failure, failed, unavailable, timeout, cancelled}`, `pending → cancelled`), rejecting illegal transitions and terminal-state mutations fail-closed.
  4. Document architecture boundary between DJ orchestration, Pranjal specialist security logic, and Shreyash frontend presentation.
- **Tests:** `backend/tests/test_day113_agent_architecture_contracts.py` (schema validation, strict booleans, extra-key rejection, immutable authorization lock, legal vs illegal lifecycle transitions, timeout ceilings).
- **Acceptance Criteria:** Contracts match Pranjal/Shreyash canonical enums verbatim; zero edits to `backend/app/llm/` or protected docs; all Day 113 tests pass.
- **Risks:** Schema drift during future Week 17 central integration — mitigated by aligning directly with read-only sibling branch contracts.
