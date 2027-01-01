# ADR — Phase 5 Idempotency Concurrency & Single-Flight Evaluation (`Week 20 · Day 128`)

- **ADR ID:** `ADR-P5-IDEM-002` *(complements [Phase5_Persistence_ADR.md](./Phase5_Persistence_ADR.md) `ADR-P5-PERSIST-001`; protected `Decisions.md`, `ChangeLog.md`, and `Flow.md` untouched)*
- **Status:** **`PROVISIONAL — EVALUATION & RECOMMENDATION ONLY`** *(Zero Redis/PostgreSQL persistence implemented; zero SQL migrations created or executed; Migration `014` untouched)*
- **Owner:** DJ *(Backend Architecture, Orchestration, AI Infrastructure & DevOps)*
- **Branch:** `feature/dj/day127-130`
- **Baseline:** `develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` (contains `integration/day124-126 @ 3e596da`)

---

## 1. Context & Empirical Baseline Reproduction

`IdempotencyLedger` (`backend/app/agents/communication.py:93`) is a router-scoped, single-process `OrderedDict` LRU cache (`max_entries=1024`) keyed by `(tenant_id, idempotency_key)`. `AgentCommunicationBroker.dispatch_task()` performs `get()` → `await execute_task()` → `put()` with **no in-flight lock or coalescing**.

Day 128 characterization suite ([test_day128_idempotency_concurrency.py](../../../backend/tests/test_day128_idempotency_concurrency.py)) verified five concrete behaviors of the current baseline:

1. **Sequential Replay Deduplicates:** Back-to-back calls with identical `(tenant_id, idempotency_key)` execute once (`calls=1`, `deduplicated=[False, True]`), updating `task_id` / `run_id` / `correlation_id` on replay.
2. **Concurrent Race Reproduced (`NO` Single-Flight Guarantee):** When two identical requests enter `dispatch_task()` concurrently and yield at `await`, **both observe `self._ledger.get() is None` and both execute** (`both_entered=True`, `calls=2`, `deduplicated=[False, False]`). The Day 124–126 central live staging probe observed `[False, True]` only because the fast offline MITRE handler finished before the second coroutine started.
3. **Tenant Isolation & Bounded LRU:** Keys are strictly partitioned by `(tenant_id, idempotency_key)`; `max_entries` evicts the least-recently-used entry; caller-injected empty ledgers are preserved (`LEDGER-TRUTHY-118`).
4. **Transient Failures Are Cached:** `self._ledger.put(...)` runs unconditionally on line 554, caching `UNAVAILABLE`, `TIMEOUT`, and `FAILED` outcomes until LRU eviction. Consequently, retrying a transient `503`/`504` with the same `idempotency_key` replays the cached failure instead of re-executing!
5. **Chained Partial-Failure Caching:** In `execute_chained_handoff()`, step keys derive deterministically (`{key}-s0`, `{key}-s1`). A cached step 0 `COMPLETED` and step 1 `UNAVAILABLE` both persist and replay as `deduplicated=True` (`step0_calls=1`, `step1_calls=1`) until LRU eviction.
6. **Zero Durability / Multi-Worker Scope:** All state vanishes on process restart and is isolated per OS process (`--workers 1` constraint).

---

## 2. Evaluation of Single-Process In-Flight Locking

Can an in-flight lock safely improve single-process concurrency?

**Yes — strictly within one OS process and one Python event loop — with careful lifecycle guards:**
- **Mechanism:** Maintain a bounded `_inflight: dict[tuple[str, str], asyncio.Future[AgentResultEnvelope]]` alongside `_store: OrderedDict`.
  - Leader sees miss in `_store` and `_inflight`, inserts an uncompleted `Future`, runs `execute_task()`, stores result (if cacheable), sets the `Future` result/exception, and removes the key in `finally:`.
  - Follower sees active `Future` in `_inflight`, awaits `asyncio.shield(fut)` (so cancelling follower **never** cancels the leader's task!), and copies the result with `deduplicated=True` and the follower's own `task_id` / `run_id` / `correlation_id`.
- **Critical Edge Cases:**
  1. **Leader Cancellation:** If the leader task receives `CancelledError`, the leader must cancel or propagate cleanly to waiters and **delete** the `_inflight` key in `finally:` so keys never leak or deadlock.
  2. **Transient Failure Policy:** Cache only `COMPLETED` (and deterministic `REJECTED`/`UNSUPPORTED_TASK` if desired); **do not** permanently cache retryable `TIMEOUT` / `UNAVAILABLE` failures — or apply a short failure TTL (e.g. `5–15s`).
  3. **Memory Cap:** Cap `_inflight` size (e.g. `max_inflight=256`, failing closed `503` if exceeded) and preserve LRU cap on `_store`.
  4. **Event-Loop Affinity:** `asyncio.Future` belongs to one event loop; never share one `IdempotencyLedger` instance across threads or separate event loops.
  5. **What It Still Cannot Do:** Never provides cross-worker deduplication (`--workers > 1`), container-replica consistency, or restart durability.

---

## 3. Options Comparison

### Option A — Improved In-Memory Single-Process Idempotency *(Recommended Short-Term for `--workers 1` Staging)*
- Per-key `_inflight` `asyncio.Future` coalescing (leader-follower, `asyncio.shield()` for waiters, `finally:` cleanup).
- Optional TTL per entry + explicit policy against caching retryable `TIMEOUT` / `UNAVAILABLE` errors.
- Preserves exact `(tenant_id, idempotency_key)` partitioning and `max_entries` LRU bound.
- **Strictly `--workers 1`, zero durability, zero distributed guarantee.**

### Option B — Approval-Gated Persistent Backing Store *(Redis Ephemeral vs PostgreSQL Durable — NOT Implemented)*
- **Option B1 — Redis (`SET key NX PX <ttl_ms>` lease + TTL payload cache):**
  - Shared across all uvicorn workers and containers without SQL DDL.
  - Key namespace: `autosoc:p5:idem:{tenant_id}:{sha256(idempotency_key)}`.
  - Requires lease-renewal or crash-orphan expiry handling, payload scrubbing before write, `model_validate_json()` re-validation on read, and explicit fail-closed **`HTTP 503`** when Redis is unavailable.
  - Still volatile (lost on Redis flush / OOM / TTL expiry); not a compliance archive.
- **Option B2 — PostgreSQL (`Migration 015+`, `UNIQUE (tenant_id, idempotency_key)`):**
  - Durable ACID storage surviving app & Redis restarts; pairs naturally with durable `agent_investigations` and `agent_investigation_steps` tables.
  - Requires atomic `INSERT ... ON CONFLICT (tenant_id, idempotency_key) DO NOTHING` state-machine (`in_progress` lease + `completed` payload), retention pruning, encryption/redaction discipline, and strict `WHERE tenant_id = :t`.
  - **Blocked by `SCH-71-01` (Migration `014` approval gate) and explicit Project Owner DDL authorization.**

| Dimension | Option A: In-Memory + In-Flight Lock | Option B1: Redis Lease + TTL *(Gated)* | Option B2: PostgreSQL `015+` *(Gated)* |
|---|---|---|---|
| **Consistency** | Strong within 1 event loop | Lease-based eventual (TTL window) | Strong ACID (`UNIQUE` constraint) |
| **Single-Flight Concurrency** | Exact within 1 worker (`asyncio.Future`) | Cross-worker via `SET NX PX` + wait/409 | Cross-worker via row lock / `ON CONFLICT` |
| **Distributed Guarantee** | **None (`--workers 1` only)** | Yes (within Redis cluster & TTL) | Yes (durable across replicas) |
| **Restart Behavior** | State lost (`404` / re-executes) | Survives app restart (lost on flush) | Survives app & Redis restarts |
| **Failure Handling** | Zero external outage modes; skip caching retryable errors | Fail-closed `503` on Redis outage; orphan lease expires at TTL | Fail-closed `503` on PG outage; explicit lease timeout reaper |
| **Tenant Isolation** | Tuple key `(tenant_id, key)` | Namespaced key + body `tenant_id` check on read | `WHERE tenant_id = :t` + composite unique index |
| **Operational Complexity** | Low (stdlib `asyncio` only) | Medium (Redis HA, TTL tuning, serialization checks) | High (DDL, migrations, backups, vacuum/retention) |
| **DDL / Approval Gate** | None (code-only) | Approval-gated (no SQL DDL) | Blocked by `SCH-71-01` + Migration `015+` DDL approval |
| **Testing Implications** | Deterministic unit + `asyncio.gather` race tests | Requires live Redis outage, lease-expiry & multi-worker tests | Requires PG transactional race, rollback & migration tests |

---

## 4. Recommendation & Trade-Offs

1. **Immediate (Next Authorized Window, `--workers 1` Staging):** Adopt **Option A** (bounded in-flight `asyncio.Future` coalescing + explicit non-caching of retryable `TIMEOUT`/`UNAVAILABLE` outcomes + optional entry TTL) as a minimal, zero-DDL hardening step. Explicitly keep the `--workers 1` deployment constraint and never claim distributed idempotency.
2. **Multi-Worker Staging (Approval-Gated):** Implement **Option B1 (Redis)** only when the Project Owner authorizes multi-worker staging and fail-closed `503` semantics.
3. **Production / Compliance Durability (Approval-Gated):** Implement **Option B2 (PostgreSQL Migration `015+`)** only after resolving `SCH-71-01` (Migration `014`) and approving retention/encryption policies.

**Trade-Off Summary:** Option A eliminates the reproducible single-process concurrent duplicate race immediately with zero infrastructure risk or schema drift, at the explicit cost of restart volatility and single-worker affinity. Option B closes multi-worker and durability gaps but introduces distributed lease complexity, outage blast radius (`503`), and (for B2) DDL governance gates.

*Explicit confirmation: Zero Redis/PostgreSQL persistence code, zero DDL, and zero changes to Migration `014` were introduced during Day 128.*
