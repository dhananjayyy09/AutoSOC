# ADR — Phase 5 Multi-Agent Persistence & Idempotency Architecture (`Week 18 · Day 120`)

- **ADR ID:** `ADR-P5-PERSIST-001` *(standalone doc; protected `Decisions.md`, `ChangeLog.md`, and `Flow.md` untouched)*
- **Status:** **`PROVISIONAL — PROPOSED FOR PROJECT OWNER REVIEW`** *(No Redis persistence implemented; no SQL migrations created or executed)*
- **Owner:** DJ *(Backend Architecture, Persistence Architecture & DevOps)*
- **Branch:** `feature/dj/day120-123`
- **Baseline:** `develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de` (descendant of `integration/day117-119 @ 3806990`)

---

## 1. Context & Problem Statement

AutoSOC Phase 5 currently operates completely in-process and unmounted:
- `AgentRegistry` (`backend/app/agents/registry.py`): single-process Python `dict` mapping `agent_id -> RegisteredAgentEntry`.
- `IdempotencyLedger` (`backend/app/agents/communication.py`): single-process `OrderedDict` LRU cache keyed by `(tenant_id, idempotency_key)` with `max_entries=1024`.
- Investigation records: currently returned directly from `execute_run()` / `execute_chained_handoff()`; no durable `investigations` SQL table exists, and SQL Migration `014` remains approval-gated (`SCH-71-01`).

Before Phase 5 HTTP routes (`/api/v1/agents`, `/api/v1/investigations`, `/api/v1/investigations/{id}`) can move beyond single-worker isolated staging, the team must choose a persistence and idempotency architecture that satisfies tenant isolation, failure honesty, restart behavior, and multi-worker consistency without introducing unauthorized DDL or silent state loss.

---

## 2. Options Considered

### Option A — Existing In-Memory Single-Process Model *(Current Baseline)*
- **Components:** `AgentRegistry` (static startup dict), `IdempotencyLedger` (`OrderedDict`, `max_entries=1024`), and an optional bounded in-memory `InMemoryInvestigationStore` (tenant-partitioned `OrderedDict`, LRU cap e.g. `1024` records per process, used ONLY inside isolated Day 121 router tests / `--workers 1` staging).
- **Idempotency:** Exact lookup by `(tenant_id, idempotency_key)` within one Python event loop; `LEDGER-TRUTHY-118` ensures caller-injected empty ledgers are preserved.
- **Pros:** Zero external failure modes, zero DDL/migration dependency, zero credential storage risk, deterministic unit/integration testing, sub-millisecond overhead.
- **Cons:** Lost on process restart or crash; NOT shared across uvicorn workers or replicas; bounded LRU silently evicts older entries under high volume; concurrent identical HTTP requests across workers can execute duplicate specialist chains.

### Option B — Optional Redis-Backed Ephemeral Store *(PROVISIONAL Future Option — NOT Implemented)*
- **Conceptual Design (Reference Only):**
  - Idempotency key: `autosoc:p5:idem:{tenant_id}:{sha256(idempotency_key)}` using atomic `SET key value NX PX <ttl_ms>` for in-flight claim + final serialized `AgentResultEnvelope` replacement upon completion (TTL e.g. `300–3600s`).
  - Investigation record store: `autosoc:p5:inv:{tenant_id}:{investigation_id}` JSON string (bounded payload size, TTL e.g. `24h`) + per-tenant sorted set index `autosoc:p5:inv_idx:{tenant_id}` scored by `created_at` epoch ms (capped via `ZREMRANGEBYRANK` to limit memory).
  - `AgentRegistry`: **Stays code-defined in-process per worker** (handlers are Python coroutines; never deserialize executable code from Redis!). Optional Redis hash for fleet operational status reporting only.
- **Idempotency:** Atomic cross-worker claim (`SET NX PX`) prevents concurrent duplicate runs across workers while the TTL holds; requires explicit handling of crashed workers leaving an `"in_progress"` claim until lease expiry.
- **Failure Mode Policy:** **Fail-closed (`HTTP 503`)** for investigation state writes/lookups when Redis is down (never silently return empty list `[]` or pretend a run was stored!). **Explicit choice needed for idempotency** during Redis outages: fail-closed `503` (strictly prevents duplicate execution — recommended for `POST /api/v1/investigations`) vs fail-open single-process fallback (risks duplicates across workers).
- **Pros:** Reuses existing Redis service (`verify.py`: `1.34ms` live on central host); shares state across multi-worker uvicorn/containers; automatic TTL eviction; zero SQL DDL required.
- **Cons:** Ephemeral (not an immutable audit/compliance archive); Redis flush/OOM eviction drops history & idempotency keys; requires strict tenant prefixing and `scrub_llm_error_message()` before storage; adds network latency + serialization/deserialization trust-boundary validation (`model_validate_json` on every read).

### Option C — Future SQL Persistence (`PostgreSQL Migration 015+`) *(Deferred — Requires Approval)*
- **Conceptual Design (Reference Only — NO Migration Created):**
  - Normalized tables (only after `SCH-71-01` / Migration `014` disposition): `agent_investigations` (PK `investigation_id`, indexed `(tenant_id, created_at DESC)`, FK-optional `alert_id`/`incident_id`, lifecycle `status`, `summary`, `advisory_only` CHECK `TRUE`, `action_authorization_granted` CHECK `FALSE`, `error_json`), `agent_investigation_steps` (FK `investigation_id`, `request_id`, `agent_id`, `task_type`, `status`, flattened sanitized `result_json` capped at `131,072` bytes), and `agent_idempotency_keys` (`UNIQUE (tenant_id, idempotency_key)`, `expires_at`, `investigation_id`).
- **Pros:** ACID durability across restarts and Redis flushes; exact pagination (`COUNT(*)` + `LIMIT/OFFSET`); relational queries joining alerts/incidents; long-term retention and compliance export readiness; supports future `202 Accepted` async job queues.
- **Cons:** Blocked by `SCH-71-01` (Migration `014` approval gate) and strict no-DDL Phase 5 boundary; requires migration rollback design, index sizing, retention pruning job, JSONB size guardrails, and strict tenant `WHERE tenant_id = :t` enforcement (plus optional RLS ADR).

---

## 3. Side-by-Side Comparison Matrix

| Dimension | Option A: In-Memory (Current) | Option B: Redis Ephemeral *(Not Built)* | Option C: PostgreSQL `015+` *(Not Built)* |
|---|---|---|---|
| **Durability** | None (RAM only) | Volatile / AOF-dependent (TTL-bounded) | Durable ACID (backup-eligible) |
| **Restart Behavior** | All runs & idempotency keys lost (`404` post-restart) | Survives app restart (lost on Redis flush / TTL) | Survives app & Redis restarts |
| **Multi-Worker Behavior** | Broken (isolated per worker process) | Shared across all workers/replicas | Shared + transactional across replicas |
| **Idempotency Guarantee** | Exact within 1 event loop (LRU-bounded) | Cross-worker atomic `SET NX PX` (TTL-bounded) | Durable `UNIQUE (tenant_id, key)` constraint |
| **Eviction Mechanism** | Deterministic LRU (`max_entries=1024`) | TTL + optional `maxmemory` / sorted-set cap | Explicit retention policy / archive job |
| **Failure Modes** | Process OOM / restart resets state | Redis timeout/down -> `503`/`504`; lease orphan on crash | PG timeout/down -> `503`/`504`; lock contention |
| **Tenant Isolation Boundary** | Dict key `(tenant_id, id)` + strict lookup | Key namespace `autosoc:p5:*:{tenant_id}:*` + body check on read | `WHERE tenant_id = :tenant_id` + DB constraints |
| **Secret / Malformed Risk** | Low (in-memory Pydantic objects) | Medium (re-validate `model_validate_json` + redact before write) | Medium-High (long-lived disk storage; redact strictly) |
| **DDL / Migration Dependency** | None | None | **Blocked** (`SCH-71-01` + Migration `015+` approval) |
| **Infrastructure Cost** | Zero | Reuses existing Redis (`6379`) | Reuses existing PostgreSQL (`5432`) |
| **Recommended Environment** | Default tests & `--workers 1` isolated staging | Multi-worker staging (pending approval) | Production / compliance retention (pending ADR + DDL approval) |

---

## 4. Operational Trade-Offs & Security Requirements (All Options)

1. **Never persist raw credentials or unvalidated blobs:** Run `validate_specialist_output()` / `validate_handoff_result()` and `sanitize_agent_error_message()` BEFORE storing any record or idempotency entry.
2. **Re-validate on read (Options B & C):** Treat Redis/SQL rows as untrusted on read (`extra="forbid"`, `advisory_only is True`, `action_authorization_granted is False`, `record.tenant_id == principal.tenant_id`).
3. **Zero existence oracle:** Missing and cross-tenant investigation lookups MUST both return `HTTP 404` regardless of backing store.
4. **Honest degradation:** Never return `200 []` when a backing store fails; return `HTTP 503` / `HTTP 504`.
5. **Single-worker constraint for Option A:** Any isolated staging deployment using Option A MUST run with `--workers 1` and document that restarts clear investigation history.
6. **Memory ceiling:** Enforce strict per-tenant caps (e.g. `1024` records) and `MAX_SPECIALIST_OUTPUT_BYTES = 131_072` per step to prevent RAM exhaustion (critical on constrained hosts like `RAM-HOST-01`).

---

## 5. `PROVISIONAL` Recommendation

1. **Days 120–123 (Active Window):** Retain **Option A** (in-memory, single-process, `--workers 1`) strictly inside isolated unmounted router modules and unit/integration tests. Do **NOT** implement Option B or Option C yet.
2. **Next Milestone (Approval-Gated Multi-Worker Staging):** If multi-worker staging is requested by the Project Owner, approve **Option B (Redis-backed idempotency + TTL run cache)** as a separate scoped implementation with fail-closed `503` behavior.
3. **Production Readiness (Approval-Gated):** Approve **Option C (PostgreSQL Migration `015+`)** only after Project Owner disposition of `SCH-71-01` (Migration `014`) and retention/encryption policy sign-off.

*Explicit confirmation: Zero Redis persistence code was implemented and zero SQL migrations were created or executed as part of this ADR.*
