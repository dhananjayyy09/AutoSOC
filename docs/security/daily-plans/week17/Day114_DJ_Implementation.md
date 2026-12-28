# Day 114 — DJ Implementation Plan (`Phase 5 · Week 17`)

- **Objective:** Implement the bounded supervisor/orchestrator foundation with a controlled agent registry, deterministic routing, strict unknown-agent rejection, bounded timeouts, safe failure handling, and unconditional blocking of high-impact actions.
- **Dependencies:** Day 113 `contracts.py` and `lifecycle.py`.
- **Files to Inspect:** `backend/app/agents/contracts.py`, `backend/app/agents/lifecycle.py`.
- **Implementation Steps:**
  1. Create `backend/app/agents/registry.py` (`AgentRegistry`, `RegisteredAgentEntry`, `AgentHandlerProtocol`) supporting explicit registration, duplicate-registration rejection, operational status tracking (`available`, `busy`, `degraded`, `unavailable`, `disabled`, `unknown`), task-type compatibility enforcement, and fail-closed lookup preventing unknown/disabled agents from executing.
  2. Create `backend/app/agents/supervisor.py` (`MultiAgentSupervisor`) providing explicit task acceptance, input validation, deterministic routing by `(agent_id, task_type)`, per-agent `asyncio.wait_for` timeout clamping to ceiling budgets, high-impact action blocking, and immutable failure-cannot-become-success semantics.
- **Tests:** `backend/tests/test_day114_supervisor_and_registry.py` (registration, duplicate rejection, disabled/unknown-agent rejection, deterministic routing, timeout enforcement, exception/failure isolation, high-impact action refusal).
- **Acceptance Criteria:** Zero unregistered or disabled agents can execute; timeouts and exceptions yield terminal non-success statuses with `action_authorization_granted=False`.
- **Risks:** Unbounded fan-out or runaway tasks — mitigated by hard step count and per-task timeout ceilings.
