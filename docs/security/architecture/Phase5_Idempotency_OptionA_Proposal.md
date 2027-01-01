# Phase 5 Idempotency Option A — Technical Assessment & Implementation Proposal

- **Document Status:** `ASSESSMENT & PROPOSAL ONLY — NOT IMPLEMENTED, NOT AUTHORIZED`
- **Complements:** [Phase5_Idempotency_Concurrency_ADR.md](./Phase5_Idempotency_Concurrency_ADR.md) (`ADR-P5-IDEM-002`) and [Phase5_Persistence_ADR.md](./Phase5_Persistence_ADR.md) (`ADR-P5-PERSIST-001`)
- **Author / Owner:** DJ *(Backend Architecture, Orchestration, AI Infrastructure & DevOps)*
- **Branch:** `feature/dj/day131-133`
- **Baseline:** `develop @ 774aece3d874cc7bd4d5598b4922999f67ac3e2e` (contains `integration/day127-130 @ 81990f195edd585906d1aba06be71ca0931099cb`)
- **Approval Gate:** **Option A, Option B1 (Redis), and Option B2 (PostgreSQL Migration `015+`) are NOT implemented in Days 131–133.** Zero edits were made to `backend/app/agents/communication.py`, Redis, PostgreSQL DDL, or SQL migrations.

---

## 1. Confirmed Baseline Defects (Repository Citations)

Inspection of `backend/app/agents/communication.py` on `774aece3d874cc7bd4d5598b4922999f67ac3e2e` confirms the exact baseline behaviors previously characterized in `test_day128_idempotency_concurrency.py`:

| Defect | Location | Observed Behavior |
|---|---|---|
| Concurrent duplicate execution race | `IdempotencyLedger` (`communication.py:93`) and `AgentCommunicationBroker.dispatch_task()` (`communication.py:508-555`) | `get()` → `await execute_task()` → `put()` has no in-flight synchronization; two concurrent identical `(tenant_id, idempotency_key)` calls both miss and execute (`calls=2`, `deduplicated=[False, False]`). |
| Unconditional failure caching | `AgentCommunicationBroker.dispatch_task()` (`communication.py:553-554`) | `self._ledger.put(task.tenant_id, task.idempotency_key, last_result)` executes unconditionally regardless of status, caching retryable `TIMEOUT`, `UNAVAILABLE`, and `FAILED` envelopes until LRU eviction (`max_entries=1024`). |
| Partial-failure chained caching | `_derive_step_idempotency_key()` (`communication.py:425-431`) & `execute_chained_handoff()` | Deterministic keys (`{base_key}-s{idx}` or `hnd-{sha256[:12]}-s{idx}`) persist step 0 `COMPLETED` alongside step 1 `UNAVAILABLE`, preventing transparent retry of step 1 under the same base key. |
| Single-process volatility | `IdempotencyLedger._store` (`OrderedDict`) | Lost on process restart; zero cross-worker or multi-replica deduplication (`--workers 1` mandatory). |

---

## 2. Narrowly Scoped Proposal: Option A (Single-Process In-Flight Coalescing)

Option A is strictly a **single-process, single-event-loop** hardening change with zero Redis/PostgreSQL dependencies and zero SQL DDL.

### 2.1 Data Structures

Extend `IdempotencyLedger` (with backward-compatible constructor defaults):

- `_store: OrderedDict[tuple[str, str], tuple[AgentResultEnvelope, Optional[float]]]` — existing LRU cache capped at `max_entries=1024`, paired with an optional monotonic expiry timestamp (`None` or `time.monotonic() + ttl_seconds`).
- `_inflight: dict[tuple[str, str], asyncio.Future[AgentResultEnvelope]]` — active in-flight coalescing entries capped at `max_inflight=256`.
- `_loop_id: Optional[int]` — lazily bound on first async operation to detect illegal cross-event-loop sharing fail-closed.

### 2.2 Leader / Follower State Machine

For a non-`None` `idempotency_key`, compute `key = (task.tenant_id, task.idempotency_key)`:

1. **Event-loop affinity check:** Verify `id(asyncio.get_running_loop()) == ledger._loop_id` (bind if `None`; raise `RuntimeError` fail-closed if mismatched — prevents silent cross-loop corruption if a test or server misconfigures thread pooling).
2. **Completed cache hit (non-expired):** If `key` is in `_store` and unexpired, promote via `move_to_end(key)` and return `cached.model_copy(update={"task_id": ..., "run_id": ..., "correlation_id": ..., "deduplicated": True, "advisory_only": True, "action_authorization_granted": False})`. Expired entries are evicted immediately.
3. **Follower join:** If `key` is already in `_inflight`, **do not** start another execution. Await `asyncio.shield(fut)`:
   - On success: return a copy with the follower's `task_id`, `run_id`, `correlation_id`, `deduplicated=True`, and immutable authorization flags (`advisory_only=True`, `action_authorization_granted=False`).
   - On follower cancellation (`asyncio.CancelledError`): propagate `CancelledError` to the follower only; **`asyncio.shield()` prevents cancelling the leader's task or removing `_inflight[key]`**.
   - On leader failure/cancellation propagated through `fut`: return a sanitized copy (or re-raise `CancelledError` if the leader itself was cancelled, leaving `_inflight[key]` cleared by the leader's `finally:`).
4. **In-flight saturation guard:** If `key` is absent from both `_store` and `_inflight` and `len(_inflight) >= max_inflight`, **fail closed** with a non-cached `AgentResultEnvelope(status=UNAVAILABLE, error=AgentErrorInfo(category=UNAVAILABLE, code="idempotency_inflight_capacity", retryable=True))` — maps to HTTP `503` without poisoning `_store`.
5. **Leader registration (synchronous before first `await`):** Create `fut = loop.create_future()`, store `_inflight[key] = fut` **with zero `await` between check and insert** so concurrent coroutines on the same event loop cannot both become leader.
6. **Leader completion & cleanup (`try / except / finally`):**
   - On normal `last_result`: cache in `_store` **only if cacheable** (Section 2.4). Call `if not fut.done(): fut.set_result(last_result)`.
   - On `BaseException` (including `asyncio.CancelledError`):
     - Do **not** store anything in `_store`.
     - If `not fut.done()`: either `fut.cancel()` (for `CancelledError`) or `fut.set_exception(exc)` followed by touching `fut.exception()` only if no waiters exist — specifically track a `waiter_count` integer per inflight entry so Python never emits *"Future exception was never retrieved"* when the leader fails alone!
   - `finally:` **unconditionally pop** `_inflight.pop(key, None)` only if `_inflight.get(key) is fut` so keys can never leak or deadlock.

### 2.3 Worker-Count & Deployment Semantics

- **Hard constraint:** `--workers 1` remains mandatory for any staging deployment relying on Option A.
- Running `--workers N` (`N > 1`) creates `N` independent Python processes, `N` independent `_store` dicts, and `N` independent `_inflight` maps — concurrent duplicates routed to different workers **will still execute twice**.
- Option A makes **zero** distributed, HA, or restart-durability claims.

### 2.4 Retry & Outcome Cacheability Policy

| Execution Outcome | Recommended Cache Policy | Rationale |
|---|---|---|
| `COMPLETED` | **Cache** (default TTL e.g. `300s` or explicit PO value; bounded by LRU `max_entries=1024`) | Primary idempotency guarantee; prevents re-running completed investigations. |
| `UNAVAILABLE` (retryable) | **Do NOT cache** | Allows callers retrying after transient backend/dependency hiccup to re-execute cleanly. |
| `TIMEOUT` (retryable) | **Do NOT cache** | Prevents locking an idempotency key to a transient `504` gateway timeout. |
| `FAILED` (`INTERNAL_ERROR` / retryable categories) | **Do NOT cache** if `error.retryable is True`; non-retryable policy requires PO decision | Avoids masking transient faults while letting PO decide whether deterministic validation errors should replay. |
| `REJECTED` / `UNSUPPORTED_TASK` | **Open policy decision (PO sign-off)** — recommend short TTL (`15–60s`) or non-cached (deterministic cheap reject) | Prevents callers from bypassing validation while keeping `_store` capacity focused on completed work. |
| `in_progress` saturation (`idempotency_inflight_capacity`) | **Never cache** | Backpressure signal (`503`) must clear immediately when active tasks finish. |

### 2.5 Implications for `execute_chained_handoff()` Step Keys

With `_derive_step_idempotency_key()` unchanged (`{base_key}-s{idx}`):

- **Before Option A:** Step 0 (`COMPLETED`) and Step 1 (`UNAVAILABLE`) are both cached; retrying with the same `base_key` replays both and never recovers Step 1.
- **After Option A (non-caching retryable errors):** Step 0 replays as `deduplicated=True` (no duplicate work on Step 0), while Step 1 misses and re-executes cleanly.
- **Subtle edge case to verify during implementation:** Two concurrent chained runs sharing `base_key` must still align `run_id` / `correlation_id` per caller on replay AND preserve `prev_validated` through `validate_handoff_result()` so a coalesced Step 0 output still passes the fail-closed trust gate before Step 1 starts.

---

## 3. Options Comparison (Summary vs `ADR-P5-IDEM-002`)

| Option | Single-Process Race | Transient Failure Retry | Multi-Worker (`>1`) | Restart Durability | DDL / Approval Gate |
|---|---|---|---|---|---|
| **Baseline (`774aece`)** | Reproducible race (`calls=2`) | Blocked (cached until eviction) | None | None | Current state |
| **Option A** *(this proposal)* | Fixed (`calls=1`, `asyncio.Future`) | Fixed (retryable errors uncached) | **None (`--workers 1` only)** | **None** | Code-only; **PO approval required** |
| **Option B1 (Redis)** | Cross-worker (`SET NX PX` lease) | Fixed via lease release on error | Yes (within Redis cluster/TTL) | Survives app restart (lost on flush) | No DDL; **PO approval + outage `503` sign-off required** |
| **Option B2 (PostgreSQL `015+`)** | Cross-worker (ACID `UNIQUE`) | State-machine row update | Yes (durable across replicas) | Durable | **Blocked by `SCH-71-01` (`014`) + Migration `015+` DDL approval** |

---

## 4. Planned Verification Matrix (When Authorized)

| # | Test Case | Expected Result | Class |
|---|---|---|---|
| 1 | Two concurrent identical `(tenant_id, key)` calls with `asyncio.Event` barrier | `calls=1`; leader `deduplicated=False`, follower `deduplicated=True`; matching `result.data`, distinct caller `task_id`/`run_id`/`correlation_id` | `FIXTURE` |
| 2 | Concurrent same `key` across `tenant-alpha` and `tenant-beta` | `calls=2`; zero cross-tenant coalescing or leakage | `FIXTURE` |
| 3 | Follower task cancelled while leader blocked on `await` | Leader completes cleanly & caches `COMPLETED`; follower raises `CancelledError`; `_inflight` empty | `FIXTURE` |
| 4 | Leader task cancelled with 1 waiting follower | Both exit cancelled; `_inflight` popped in `finally:`; `_store` empty; subsequent retry executes cleanly | `FIXTURE` |
| 5 | Leader raises unexpected `RuntimeError` (alone & with follower) | `_inflight` popped; `_store` empty; no *"Future exception was never retrieved"* warning | `FIXTURE` |
| 6 | `_inflight` reaches `max_inflight` ceiling | Extra distinct key returns fail-closed `UNAVAILABLE` (`retryable=True`) and is not cached | `FIXTURE` |
| 7 | `UNAVAILABLE` and `TIMEOUT` outcomes under `idempotency_key` | Not cached; immediate retry executes fresh attempt (`calls=2`) | `FIXTURE` |
| 8 | Entry TTL expiry | Replay before TTL hits cache; replay after TTL re-executes | `FIXTURE` |
| 9 | Chained handoff: Step 0 `COMPLETED`, Step 1 `UNAVAILABLE`, then retry | Step 0 `deduplicated=True` (`step0_calls=1`); Step 1 re-executes (`step1_calls=2`) | `FIXTURE` |
| 10 | Cross-event-loop reuse attempt | Raises `RuntimeError` fail-closed rather than awaiting foreign `Future` | `FIXTURE` |

---

## 5. Explicit Project Owner Approval Dependency

Implementation of **Option A** (or Option B1 / B2) is **strictly gated** on explicit Project Owner approval confirming:

1. Authorization to modify `IdempotencyLedger` and `AgentCommunicationBroker.dispatch_task()` in `backend/app/agents/communication.py` for Option A only.
2. Chosen values for `max_inflight` (proposed: `256`), default completed-entry TTL (proposed: `300s`), and cacheability policy for non-retryable `REJECTED` / `UNSUPPORTED_TASK` outcomes.
3. Explicit confirmation that **`--workers 1`** remains the supported staging topology until Option B1 (Redis) or B2 (PostgreSQL `015+`) is separately authorized.
4. Separate governance gates remain intact: Option B1 requires Redis fail-closed `503` sign-off; Option B2 remains blocked by `SCH-71-01` (Migration `014`) and Migration `015+` DDL approval.

*Reaffirmation: This document is assessment and planning only. Zero code, config, Redis, or database changes were made for `ADR-P5-IDEM-002` during Days 131–133.*
