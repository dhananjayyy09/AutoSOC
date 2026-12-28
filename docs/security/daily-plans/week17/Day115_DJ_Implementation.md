# Day 115 — DJ Implementation Plan (`Phase 5 · Week 17`)

- **Objective:** Implement the validated communication layer between supervisor and specialist agents enforcing strict input/output validation, correlation/run ID propagation, idempotent duplicate-task protection, bounded retries without uncontrolled loops, partial-failure isolation, and zero authorization bypass from untrusted agent outputs.
- **Dependencies:** Day 113–114 `contracts.py`, `lifecycle.py`, `registry.py`, `supervisor.py`.
- **Files to Inspect:** `backend/app/agents/contracts.py`, `backend/app/agents/supervisor.py`, `backend/app/llm/provider_contract.py` (read-only).
- **Implementation Steps:**
  1. Create `backend/app/agents/communication.py` (`AgentCommunicationBroker`, `IdempotencyLedger`, `RetryPolicy`, `InvestigationRunResult`) enforcing strict Pydantic input/output validation, tenant-match enforcement, `correlation_id` / `run_id` propagation, secret-scrubbed error payloads, duplicate `(tenant_id, idempotency_key)` deduplication returning cached terminal/in-flight state without re-execution, bounded retry policy (only retryable transient failures, hard `max_retries <= 2`, zero retry on `invalid_input` / `tenant_isolation_violation` / `unauthorized_action_requested`), and per-task failure isolation inside multi-agent runs (`partial_failure` aggregation).
  2. Enforce post-execution sanitization verifying untrusted output cannot flip `action_authorization_granted`, inject `tenant_id`, or mask a failed specialist as `completed`.
- **Tests:** `backend/tests/test_day115_agent_communication_reliability.py` (input/output validation, correlation propagation, idempotent dedup, bounded retries vs non-retryable rejection, partial-failure isolation across unrelated tasks, provider unavailability, untrusted output authorization lock, secret scrubbing).
- **Acceptance Criteria:** Zero duplicate executions under matching idempotency keys; failed tasks cannot corrupt sibling runs or grant actions.
- **Risks:** Memory growth of in-memory idempotency ledger — mitigated by bounded LRU max entries (`max_entries=1024`).
