# Phase 5 Idempotency Option A v2 — Revised Technical Proposal (`ADR-P5-IDEM-002`)

- **Document Status:** **`PROPOSAL ONLY — NOT IMPLEMENTED, NOT APPROVED`**
- **Supersedes (for review):** [Phase5_Idempotency_OptionA_Proposal.md](./Phase5_Idempotency_OptionA_Proposal.md) *(v1 preserved untouched for audit traceability)*
- **Complements:** [Phase5_Idempotency_Concurrency_ADR.md](./Phase5_Idempotency_Concurrency_ADR.md) (`ADR-P5-IDEM-002`) and [Phase5_Persistence_ADR.md](./Phase5_Persistence_ADR.md) (`ADR-P5-PERSIST-001`)
- **Author / Owner:** DJ *(with Pranjal adversarial risk review & Project Owner approval gate)*
- **Branch / Baseline:** `feature/dj/day134-137` from `develop @ 87ee9f5ff0ba17cd4ce07fe12471fc8c0ecb28f3` (plan commit `e13c9ae`)
- **Hard Boundary:** Zero edits made to `backend/app/agents/communication.py`, Redis, PostgreSQL DDL, or SQL migrations (`014` untouched, no `015+`).

---

## 1. Reproduced Baseline Defects

Both `backend/tests/test_day128_idempotency_concurrency.py` and `backend/tests/test_day132_idempotency_option_a_review.py` remain live and reproducible on `87ee9f5`:

- Concurrent duplicate race in `dispatch_task()` (`communication.py:508-555`): `get()` → `await execute_task()` → `put()` executes twice (`calls=2`, `deduplicated=[False, False]`).
- Unconditional caching of retryable `UNAVAILABLE` / `TIMEOUT` failures (`communication.py:554`).
- Same-tenant key reuse across mismatched `agent_id` / `task_type` returns wrong task output (`IDEM-OPT-A-01`).
- Global LRU eviction lets Tenant A evict Tenant B (`IDEM-OPT-A-02`).
- Shallow `.model_copy()` shares nested `.data` dict across cached replay (`IDEM-OPT-A-04`).
- `_derive_step_idempotency_key("foo", 0) == "foo-s0"` collides with standalone task key `"foo-s0"` (`IDEM-OPT-A-06`).
- Zero durability and zero cross-worker deduplication (`--workers 1` mandatory).

---

## 2. Explicit Disposition of All Eight Design Risks (`IDEM-OPT-A-01..08`)

| Risk ID | Risk Description | v1 Gap | Option A v2 Design Resolution |
|---|---|---|---|
| **`IDEM-OPT-A-01`** | Same-tenant request-fingerprint mismatch | Missing | Compute canonical SHA-256 `request_fingerprint` over `(namespace, agent_id, task_type, canonical_json(payload), sorted(evidence_refs), effective_timeout_bucket, max_retries)`. Store alongside both `_inflight` and `_store` entries. Reuse of same `(tenant_id, key)` with a **different** fingerprint fails closed with non-cached `AgentResultEnvelope(status=REJECTED, error.code="idempotency_key_payload_mismatch", retryable=False)` (maps to **HTTP `409 Conflict`** at HTTP layer when authorized). |
| **`IDEM-OPT-A-02`** | Cross-tenant `_inflight` saturation & `_store` LRU eviction DoS | Missing | Replace single global caps with **two-tier quotas**: per-tenant `_inflight` cap (`max_inflight_per_tenant=32`) + global cap (`max_inflight_global=256`); per-tenant `_store` LRU cap (`max_entries_per_tenant=128`) + global cap (`max_entries_global=1024`). Tenant A exhausting its quota fails closed ONLY for Tenant A (`idempotency_tenant_capacity`, retryable `503`), never evicting Tenant B's entries. Global ceiling eviction targets the **largest tenant** exceeding its fair share before touching smaller tenants. |
| **`IDEM-OPT-A-03`** | CPython `id(loop)` reuse hazard | Missing | Store `_loop_ref: Optional[weakref.ReferenceType[asyncio.AbstractEventLoop]]`. On every async operation, verify `ref() is asyncio.get_running_loop()` (never `id(loop)`). Raise `RuntimeError("IdempotencyLedger cannot be shared across event loops")` fail-closed if `ref()` is `None` (closed loop) or a different object. |
| **`IDEM-OPT-A-04`** | Shallow `.model_copy()` shared `.data` mutation | Missing | Store frozen/deep-copied snapshot (`result.model_copy(deep=True)`) in `_store` AND return `snapshot.model_copy(deep=True, update={...caller_ids..., "deduplicated": True, "advisory_only": True, "action_authorization_granted": False})` to the leader, every follower, and every subsequent cache hit. |
| **`IDEM-OPT-A-05`** | Leader cancellation & `waiter_count` races | Partial | Wrap each entry in an `_InflightEntry(future, fingerprint, leader_task, waiter_count)`. Followers increment `waiter_count` synchronously **before** `await asyncio.shield(entry.future)` and decrement inside `finally:`. Distinct `entry.leader_cancelled: bool` flag separates leader cancellation from follower cancellation. On leader `BaseException`: do **not** cache; if `entry.waiter_count > 0`, propagate exception/cancel via `entry.future`; if `entry.waiter_count == 0`, call `entry.future.cancel()` (never `set_exception()` with zero waiters, eliminating *"Future exception was never retrieved"*). Always pop `_inflight[key]` in leader `finally:` only if `_inflight.get(key) is entry`. |
| **`IDEM-OPT-A-06`** | Step-key namespace collision (`"foo"` s0 == `"foo-s0"`) | Missing | Partition keys explicitly as **`(tenant_id, namespace, key)`** where `namespace` is `"task"` for direct `dispatch_task()` calls and `"chain"` for `execute_chained_handoff()` steps. Derive chained step key from `f"s{idx}:{sha256(f'{base_key}|{idx}|{agent_id}|{task_type}')[:16]}"`, eliminating both `"foo-s0"` standalone collisions and cross-chain key reuse across different specialist graphs. |
| **`IDEM-OPT-A-07`** | Retryable-failure caching & stale auth-denial caching | Partial | Strict allowlist caching policy: **cache ONLY `COMPLETED`** (with configurable monotonic TTL, default `300s`). **NEVER cache:** `TIMEOUT`, `UNAVAILABLE`, `idempotency_inflight_capacity`, `idempotency_tenant_capacity`, `INTERNAL_ERROR`, `TENANT_ISOLATION_VIOLATION`, `UNAUTHORIZED_ACTION_REQUESTED`, or `idempotency_key_payload_mismatch`. Optional short TTL (`15s`) for deterministic `UNSUPPORTED_TASK` only if explicitly approved by PO (default: uncached). |
| **`IDEM-OPT-A-08`** | Multi-worker / restart scope boundary | Addressed | Explicitly document and assert in deployment checks that Option A v2 provides **single-process, single-event-loop** guarantees only (`--workers 1` mandatory). Restart clears `_store` and `_inflight`. Zero distributed or compliance-archive claim. |

---

## 3. Canonical Request Fingerprint Specification

To guarantee determinism without leaking raw credentials into memory/logs:

1. Build canonical dict:
   ```python
   {
       "namespace": namespace,               # "task" | "chain"
       "agent_id": task.agent_id,
       "task_type": task.task_type,
       "payload": _canonicalize_value(task.payload),  # sorted keys, finite floats normalized via repr/round check
       "evidence_refs": sorted(set(task.available_evidence_refs)),
       "timeout_seconds": float(task.limits.timeout_seconds),
       "max_retries": int(task.limits.max_retries),
   }
   ```
2. Reject non-finite floats (`NaN`/`Infinity`) fail-closed before hashing.
3. Serialize with `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")`.
4. Hash with `hashlib.sha256(...).hexdigest()` — never retain unhashed duplicate payloads inside `_inflight`.
5. Note on `timeout_seconds`: Including `timeout_seconds` prevents a caller with `timeout_seconds=30.0` from inheriting a leader's shorter `timeout_seconds=0.5` timeout.

---

## 4. Concurrency, Atomicity & Resource-Exhaustion Semantics

- **Single-Event-Loop Atomicity:** Because Python `asyncio` is cooperatively scheduled on one thread per event loop, the check-store → check-inflight → quota-check → insert-`_inflight` sequence executes **synchronously with zero `await` points**, making leader election strictly atomic within `--workers 1`.
- **Retention & Lazy + Bounded Expiry:**
  - Monotonic clock (`time.monotonic()`) avoids wall-clock NTP jumps.
  - On lookup: evict immediately if `now >= entry.expires_at`.
  - On write: sweep up to `16` oldest expired entries across the tenant's LRU before applying quota eviction (prevents expired ghosts consuming quota).
  - Byte/payload guard (optional enhancement): reject caching any single `AgentResultEnvelope` whose serialized size exceeds `256 KiB` (bounds worst-case memory to `1024 × 256 KiB = 256 MiB`, avoiding OOM on `7.8 GB` hosts; log warning without payload).
- **Failure Semantics Summary:**
  - Follower cancelled while leader runs → follower raises `CancelledError`; leader completes & caches normally.
  - Leader cancelled with waiting followers → `entry.leader_cancelled=True`; followers receive `CancelledError`; nothing cached; `_inflight` popped; immediate retry runs fresh leader.
  - Leader raises unexpected exception → nothing cached; `_inflight` popped; if `waiter_count == 0`, cancel future cleanly (zero unhandled-exception warnings); if `waiter_count > 0`, propagate exception.
  - Tenant hits `max_inflight_per_tenant` → `UNAVAILABLE` (`retryable=True`, uncached, maps to `503`), zero impact on sibling tenants.
  - Payload fingerprint mismatch → `REJECTED` (`retryable=False`, uncached, maps to `409 Conflict` once wired).

---

## 5. Options Trade-Off Comparison

| Dimension | Baseline (`87ee9f5`) | Option A v2 *(this proposal)* | Option B1: Redis *(Gated)* | Option B2: PostgreSQL `015+` *(Gated)* |
|---|---|---|---|---|
| Single-process race | Broken (`calls=2`) | **Exact (`calls=1`)** | Cross-worker (`SET NX PX`) | Cross-worker (ACID `UNIQUE`) |
| Payload mismatch guard | None | **SHA-256 fingerprint (`409`)** | Fingerprint column/value | Fingerprint column + `UNIQUE` |
| Cross-tenant DoS isolation | None (global LRU) | **Two-tier per-tenant quotas** | Per-tenant Redis key/rate cap | Per-tenant row quota |
| Deep-copy safety | Broken (shared `.data`) | **`model_copy(deep=True)`** | JSON deserialized copy | SQL row deserialized copy |
| Retryable failure caching | Broken (cached) | **Never cached (`COMPLETED` only)** | Lease deleted on error | State-machine row update |
| Step-key collision | Vulnerable (`foo-s0`) | **Namespaced + hashed** | Namespaced + hashed | Composite `(tenant, ns, key)` |
| Multi-worker / HA | None | **None (`--workers 1` only)** | Yes (cluster/TTL) | Yes (durable ACID) |
| Restart durability | None | **None** | Survives app restart | Survives app & Redis restarts |
| External outage modes | None | **None** | Redis outage → `503` | PG outage → `503` |
| Governance gate | Current state | **PO approval (code-only)** | PO approval + `503` sign-off | Blocked by `SCH-71-01` (`014`) + `015+` DDL |

---

## 6. Revised 12-Case Acceptance Test Matrix *(When Authorized)*

| # | Test Case | Expected Result | Class |
|---|---|---|---|
| 1 | Two concurrent identical `(tenant, key)` calls with `asyncio.Event` barrier | `calls=1`, `deduplicated=[False, True]`, distinct caller IDs, deep-copied `.data` | `FIXTURE` |
| 2 | Same-tenant key reuse with different `agent_id`, `task_type`, `payload`, or `timeout_seconds` | Rejected fail-closed (`idempotency_key_payload_mismatch`, uncached) | `FIXTURE` |
| 3 | Mutating `r1.data["nested"]["tag"]` after leader returns | Subsequent replay `r2` and concurrent follower unaffected | `FIXTURE` |
| 4 | Tenant A fills `max_inflight_per_tenant` / `max_entries_per_tenant` | Tenant A gets `idempotency_tenant_capacity`; Tenant B succeeds with zero evictions | `FIXTURE` |
| 5 | Cross-tenant identical key & identical payload | `calls=2`; zero coalescing or leakage | `FIXTURE` |
| 6 | Follower cancelled while leader blocked | Leader finishes & caches `COMPLETED`; follower raises `CancelledError`; `_inflight` empty | `FIXTURE` |
| 7 | Leader cancelled with 0 and 2 waiting followers | All cancelled; `_inflight` empty; `_store` empty; immediate retry runs fresh | `FIXTURE` |
| 8 | Leader raises `RuntimeError` with 0 and 2 waiting followers | `_inflight` empty; `_store` empty; zero *"Future exception was never retrieved"* warnings | `FIXTURE` |
| 9 | `UNAVAILABLE`, `TIMEOUT`, `TENANT_ISOLATION_VIOLATION` outcomes | Never cached; retry executes fresh attempt | `FIXTURE` |
| 10 | Chained handoff: Step 0 `COMPLETED`, Step 1 `UNAVAILABLE`, then retry | Step 0 `deduplicated=True` (`step0_calls=1`); Step 1 re-executes (`step1_calls=2`) | `FIXTURE` |
| 11 | Standalone task key `"foo-s0"` vs chained base key `"foo"` | Zero collision (`namespace="task"` vs `"chain"`) | `FIXTURE` |
| 12 | Close loop 1, force GC, allocate loop 2, reuse ledger | Raises `RuntimeError` fail-closed (`weakref.ref(loop)` mismatch) | `FIXTURE` |

---

## 7. Explicit Approval Checklist (Required Before Any Code Edit)

1. Authorize modifying `backend/app/agents/communication.py` (`IdempotencyLedger`, `dispatch_task`, `execute_chained_handoff`) for Option A v2 only.
2. Confirm quotas (`max_inflight_per_tenant=32`, `max_inflight_global=256`, `max_entries_per_tenant=128`, `max_entries_global=1024`), completed TTL (`300s`), and max cached envelope size (`256 KiB`).
3. Confirm HTTP status mapping (`409` on `idempotency_key_payload_mismatch`, `503` on capacity saturation) and non-retryable rejection policy (recommended: uncached).
4. Confirm **`--workers 1`** remains the mandatory staging topology until Option B1 (Redis) or B2 (PostgreSQL `015+`) is separately approved.

*No implementation changes were made for `ADR-P5-IDEM-002` during Days 134–137.*
