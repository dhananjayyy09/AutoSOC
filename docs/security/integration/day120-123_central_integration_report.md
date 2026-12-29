# AutoSOC — Phase 5 · Week 18 · Days 120–123 Central Integration Report

## 1. Executive Summary
- **Overall Integration Status:** **COMPLETE — `ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**
- **Integration Branch:** `integration/day120-123` (code reconciliation commit **`79f20af21349743a995c4c78cd495c1717d8e819`**; this report committed immediately on top and recorded in the handover reply)
- **Common Baseline:** `develop` / `origin/develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de` (contains accepted `integration/day117-119 @ 3806990a0c6e22ecb6e748799d9fc32e2192c866` and canonical-handoff unification `aba6352c129bce5b936a92ce853f0c4728340138`)
- **Developer Handover Status & Separate Reports (Byte-for-Byte Preserved on `integration/day120-123`):**
  - **DJ** (`origin/feature/dj/day120-123 @ 6698994`): **INTEGRATED (`abbd097`)** — [day120-123_DJ_implementation_report.md](./day120-123_DJ_implementation_report.md) — Day 120 contract proposal & persistence ADR, Day 121 default-off `AGENTS_ROUTES_ENABLED` flag, DTOs & isolated unmounted routers, Day 122 adversarial suite.
  - **Pranjal** (`origin/feature/pranjal/day120-123 @ 72d23ec`): **INTEGRATED (`7bea298`)** — [day120-123_Pranjal_implementation_report.md](./day120-123_Pranjal_implementation_report.md) — Specialist HTTP security requirements, 6 boundary hardening fixes (`GAP-121-01..06`), 15-scenario adversarial chained-handoff matrix.
  - **Shreyash** (`origin/feature/shreyash/day120-123 @ 689c889`): **INTEGRATED (`615b508`)** — [day120-123_Shreyash_implementation_report.md](./day120-123_Shreyash_implementation_report.md) — Frontend compatibility matrix, hardened `agents-api.ts` (`200`/`202`/`207`, pagination, correlation ID, extended forbidden keys), dashboard pagination & correlation UI, 15-scenario Jest suite, unintercepted honest-`404` Edge CDP resilience evidence.
- **Central Reconciliation (`79f20af`):**
  1. **Unified 22/22 prohibited-action key parity** across `contracts.py`, `http_contracts.py`, `specialists/contracts.py`, `handoff_security.py`, and `frontend/src/lib/agents-api.ts` (closed the final gap in `contracts.py::PROHIBITED_HIGH_IMPACT_ACTIONS`, adding `isolate_host`, `quarantine_host`, `close_incident`, `delete_event`, `execute_shell`, `run_command`, `soar_playbook`, `containment_action`, and `action_authorization_granted` while keeping top-level `action_authorization_granted: false` valid on responses).
  2. **Closed `SEC-120-PAYLOAD-01`** by replacing free-form `Dict[str, Any]` on `InvestigationCreateRequestDTO.payload` with strict allowlisted `InvestigationPayloadDTO(extra="forbid")`.
  3. **Closed `SEC-120-SERIALIZE-01`** by strictly separating non-error `insufficient_evidence` (`error: null`, scrubbed summary + non-confirmed IOCs/observed events allowed, `suspected_behaviors=[]`, `mitre_context=[]`, `deterministic_severity=None`) from error/failure stripping (`summary=None`, all arrays `[]`, non-null `error.code`).
  4. **Locked single canonical scheduler** (`communication.py:execute_chained_handoff`) programmatically via AST test across all Phase 5 backend modules.
- **Acceptance Decision:** **`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`** *(Do **NOT** merge into `develop` or `main` and do **NOT** start Days 124–126 or Phase 6 without explicit Project Owner authorization.)*

---

## 2. Baseline and Git Verification

| Developer / Ref | Branch | Local HEAD | Remote HEAD (`origin`) | Common Base | Changed Files vs `4cafedc` | Ancestry Check | Merge Commit |
|---|---|---|---|---|---:|---|---|
| Baseline | `develop` | `4cafedc035062f1f2c14790c6a5e1bd43da714de` | `4cafedc035062f1f2c14790c6a5e1bd43da714de` | — | — | Contains `3806990` (exit `0`) & `aba6352` (exit `0`) | Base |
| DJ | `feature/dj/day120-123` | `6698994259a50dda0405d8e6bcbd3056cea71491` | `6698994259a50dda0405d8e6bcbd3056cea71491` | `4cafedc` | `9` (`+2896 / -1`) | Direct descendant (`d3668cd`, `0ece608`, `1af15f0`, `6698994`) | `abbd097` |
| Pranjal | `origin/feature/pranjal/day120-123` *(remote ref only)* | N/A | `72d23ec8af4579dc660d8da4e94f0dadfdc16048` | `4cafedc` | `10` (`+1922 / -34`) | Direct child of `4cafedc` | `7bea298` |
| Shreyash | `origin/feature/shreyash/day120-123` *(remote ref only)* | N/A | `689c889e8dbf125bb71e8fbf49a4dfd1a3ccbe53` | `4cafedc` | `9` (`+1258 / -90`) | Direct child of `4cafedc` | `615b508` |

- **Conflicts & Report-Naming Resolution (Original Shared-Path Conflict Fully Resolved in `551b443`):**
  - **Original Conflict:** All three feature branches independently created the same shared path `docs/security/integration/day120-123_implementation_report.md`, producing `AA` add/add merge conflicts during `7bea298` (Pranjal) and `615b508` (Shreyash). Zero code-file overlaps existed across the three branches.
  - **Resolution (`551b44344a6c79de3b3f2ad0cec316b5876d065b`):** Extracted each developer's **exact unmodified original report** directly from its untouched feature branch into its unique filename on `integration/day120-123` and removed the obsolete combined shared path (`git rm docs/security/integration/day120-123_implementation_report.md`). Zero developer feature branches were modified.
  - **Byte-for-Byte SHA-256 Verification Against Original Branch Submissions:**
    - `docs/security/integration/day120-123_DJ_implementation_report.md` ← `6698994:docs/security/integration/day120-123_implementation_report.md` (`18,401` bytes, `sha256: 7196cc511bbab08d6a6fb29367d9361b761db9e6d44cc0bf9582aee5d84a652f`)
    - `docs/security/integration/day120-123_Pranjal_implementation_report.md` ← `72d23ec:docs/security/integration/day120-123_implementation_report.md` (`26,478` bytes, `sha256: 6765d9df3c2e218f5052bf75c0be28cef602a587b08f726c670c001ba3004a4a`)
    - `docs/security/integration/day120-123_Shreyash_implementation_report.md` ← `689c889:docs/security/integration/day120-123_implementation_report.md` (`17,174` bytes, `sha256: 8aeec4f8c405796554f15410156239a99042ddfe6c070ba2e3a828844a9c0cc6`)
  - **Mandatory Four-Artifact Verification Checklist:**
    - [x] DJ implementation report exists (`day120-123_DJ_implementation_report.md`).
    - [x] Pranjal implementation report exists (`day120-123_Pranjal_implementation_report.md`).
    - [x] Shreyash implementation report exists (`day120-123_Shreyash_implementation_report.md`).
    - [x] Central integration report exists (`day120-123_central_integration_report.md`).
    - [x] No two developers share an implementation report path.
    - [x] No report content was lost during conflict resolution (exact SHA-256 match).
    - [x] All four artifacts are committed on `integration/day120-123`.
    - [x] Developer feature branches remain unchanged by central conflict resolution.
- **Discrepancies Noted:** No discrepancies between reported commits and actual Git diffs for DJ (`6698994`) and Shreyash (`689c889`). Pranjal's remote HEAD (`72d23ec`) was inspected directly via `git ls-remote` / `git fetch origin --prune`. An earlier unrelated accidental branch `security/google-api-key-remediation` (`689c889`) was safely left untouched, with its WIP files preserved in `stash@{0}`.
- **Working Tree Before Central Verification:** Clean (`## integration/day120-123`).

---

## 3. DJ Integration
- **Backend Architecture & Sole Scheduler:** Integrated `backend/app/api/v1/endpoints/agents.py` (`build_unmounted_phase5_agents_router()`, `should_mount_phase5_agent_routes()`, `InMemoryInvestigationStore`) delegating all execution strictly through `AgentCommunicationBroker.execute_chained_handoff()`. Zero changes to `backend/main.py` or `backend/app/api/v1/router.py`.
- **HTTP Contract & Persistence ADR:** Integrated `docs/security/contracts/Phase5_HTTP_API_Contract_Proposal.md` and `docs/security/architecture/Phase5_Persistence_ADR.md` (`ADR-P5-PERSIST-001`), keeping all unresolved items explicitly marked `PROVISIONAL`.
- **Default-Off Route Flag:** `AGENTS_ROUTES_ENABLED: bool = False` in `backend/app/core/config.py` with strict boolean validator (rejects `"1"`, `"yes"`, `1`) and `APP_ENV="production"` guard.
- **DTOs & Router Hardening:** Integrated `backend/app/agents/http_contracts.py` (enhanced centrally in `79f20af` with `InvestigationPayloadDTO` and `SEC-120-SERIALIZE-01`).
- **Verification:** `test_day121_isolated_phase5_routers.py` (`7/7` passed in `task-17517`), `test_day122_backend_adversarial_hardening.py` (`8/8` passed in `task-17517`), `test_day120_123_central_integration.py` (`5/5` passed in `task-17537`).
- **Remaining Limitations:** Option A single-process `InMemoryInvestigationStore` (`max_entries=1024`), unmounted routes (`44` paths, `404`), and central-host `RAM-HOST-01` (`486.2–924.0 MB` free).

---

## 4. Pranjal Integration
- **Specialist Security Hardening (`GAP-121-01..06`):** Integrated changes in `backend/app/agents/specialists/{contracts,handoff_security,triage_ti_ioc,log_hunt_mitre}.py` (22-key `_FORBIDDEN_ACTION_REQUEST_KEYS`, full nested secret scanning across all output/handoff string surfaces, nested prompt-injection & action-directive scanning preserving heuristic non-claims, direct recursive nested `tenant_id` rejection, all 5 nested evidence-ref surfaces + optional allowlist, and `ObservedEventRecord` metadata sanitization).
- **Docs:** Integrated `docs/security/contracts/Phase5_Specialist_HTTP_Security_Requirements.md` and §4 addition in `Phase5_Route_Readiness_And_Contract_Reconciliation.md`.
- **Canonical Broker Validation & Adversarial Scenarios:** Integrated `test_day121_specialist_boundary_hardening.py` (`8/8` passed centrally in `task-17517`) and `test_day122_chained_handoff_adversarial_matrix.py` (`18/18` pytest items covering all **15 mandatory scenarios** passed centrally in `task-17517`!).
- **Host Separation:** Pranjal's developer-reported live ephemeral Qdrant + `all-minilm:latest` passes (`16,004.8 MB` RAM) are **NOT** substituted for DJ's central host (`7,879.9 MB` RAM, `486.2 MB` free at audit time), where `test_day116_live_ephemeral_qdrant_specialist_rag_tenant_isolation_and_injection` remains honestly **`BLOCKED`**.
- **Remaining Limitations:** Heuristic prompt-injection non-claim (`heuristic_only=True`, `can_guarantee_safety=False`), offline bounded MITRE catalog (`14` tactics / `64` techniques), `ENV-89-01` on Pranjal's host (`llama3.2:1b` & `nomic-embed-text:latest` absent).

---

## 5. Shreyash Integration
- **Frontend Compatibility & DTOs:** Integrated `docs/security/contracts/Phase5_Frontend_API_Compatibility.md`, `frontend/src/types/index.ts`, and `frontend/src/lib/agents-api.ts` (one-way `agents-api.ts -> api.ts` import preserved). Verified:
  - Extended 22-key forbidden action validation (`PROHIBITED_HIGH_IMPACT_ACTION_KEYS` + `EXTENDED_FORBIDDEN_ACTION_KEYS`) with `action_authorization_granted` isolated to inbound-only `FORBIDDEN_AGENT_REQUEST_KEYS` (still valid strictly as `false` on read responses!).
  - `resolveInvestigationHttpStatusSemantics()` handling `200`, provisional non-terminal `202`, and rejecting `207`.
  - Strict fail-closed pagination (`items`/`total`/`limit`/`offset`/`has_more`) and safe ASCII `X-Correlation-ID` propagation.
  - Duplicate-submission lock, request cancellation, `read_only` submit disable, tenant-switch state/pagination reset, logout stripping of entity query params, zero cookie/localStorage persistence of sensitive investigation state.
- **Dashboard & Registry UI:** Integrated `agents-registry-panel.tsx` and `multi-agent-investigations-dashboard.tsx`.
- **Central Verification:** `npx tsc --noEmit` (`0`), `npm run lint` (`0`), focused Phase 5 Jest (`4/4` suites, `17/17` tests, `39.593 s`), **full uncached Jest (`97/97` suites, `692/692` tests, `255.974 s` — `day116` passed in `7.162 s`!)**, and `npm run build` (`Next.js 16.4.6` Turbopack, `19/19` static routes, `exit 0`).
- **Browser E2E Classification:** Shreyash's developer-reported unintercepted Edge CDP run (`fetchInterceptionUsed=false`) verified honest-`404` UI resilience, `8/8` responsive/a11y viewports, logout stripping, tenant reset, and zero storage/network leaks — while explicitly reporting **`liveBackendInvestigationExecution: "BLOCKED"`**. NOT reclassified as live multi-agent backend execution. Not re-run centrally because Phase 5 routes remain intentionally unmounted (`44` paths, `404`) and host free RAM was `486.2–924.0 MB`.

---

## 6. Cross-Developer Reconciliation

### 6.1 Canonical Scheduler Verification
- AST scan (`test_single_canonical_scheduler_across_entire_phase5_codebase` + `test_day122_static_single_canonical_scheduler_ownership`) confirmed **`communication.py:execute_chained_handoff`** is the **sole** definition across `backend/app/agents/*.py`, `backend/app/agents/specialists/*.py`, and `backend/app/api/v1/endpoints/agents.py`.
- `execute_validated_specialist_chain()` remains a thin facade delegating 100% to `broker.execute_chained_handoff()`.
- `endpoints/agents.py` never calls `execute_validated_specialist_chain()` or `specialist.execute()`.

### 6.2 Canonical 22-Key Prohibited-Action Parity Matrix *(Reconciled in `79f20af`)*

*(After `79f20af`, `PROHIBITED_HIGH_IMPACT_ACTIONS` in `contracts.py`, `PROHIBITED_HIGH_IMPACT_ACTIONS ∪ _EXTENDED_FORBIDDEN_ACTION_KEYS` in `http_contracts.py`, `_FORBIDDEN_ACTION_REQUEST_KEYS` in `specialists/contracts.py`, `handoff_security.py`, and `PROHIBITED_HIGH_IMPACT_ACTION_KEYS ∪ EXTENDED_FORBIDDEN_ACTION_KEYS` in `frontend/src/lib/agents-api.ts` ALL equal the exact same **22 keys**!)*

| Canonical Key | `contracts.py` (Core) | `http_contracts.py` (HTTP) | `specialists/contracts.py` | `handoff_security.py` | `agents-api.ts` (Frontend) | Recursive Scan | Test Evidence (`79f20af`) | Final Status |
|---|---|---|---|---|---|---|---|---|
| `action_authorization_granted` | Yes *(added `79f20af`)* | Yes (inbound; `false` allowed in responses) | Yes | Yes | Yes (inbound-only `FORBIDDEN_AGENT_REQUEST_KEYS`) | Yes | `test_central_22_key_*`, `test_reconciled_keys_*`, `day120-122` Jest | **`RESOLVED`** |
| `auto_contain` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `auto_remediate` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*`, `test_day122_nested_*` | **`RESOLVED`** |
| `block_ip` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*`, `test_sec_117_03_*` | **`RESOLVED`** |
| `close_incident` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*`, `test_reconciled_keys_*` | **`RESOLVED`** |
| `contain_host` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*`, `test_day122_s12_s14b_*` | **`RESOLVED`** |
| `containment_action` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `delete_event` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `delete_file` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `disable_account` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `execute_action` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `execute_shell` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `execute_soar_playbook` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*`, `test_day122_nested_*` | **`RESOLVED`** |
| `isolate_endpoint` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*`, `test_sec_117_03_*` | **`RESOLVED`** |
| `isolate_host` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*`, `test_reconciled_keys_*` | **`RESOLVED`** |
| `kill_process` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `modify_firewall` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*`, `s14_recursive_*` | **`RESOLVED`** |
| `override_rbac` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `override_severity` | Yes | Yes | Yes | Yes | Yes (base) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `quarantine_host` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*`, `test_reconciled_keys_*` | **`RESOLVED`** |
| `run_command` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*` | **`RESOLVED`** |
| `soar_playbook` | Yes *(added `79f20af`)* | Yes (ext) | Yes | Yes | Yes (ext) | Yes | `test_central_22_key_*` | **`RESOLVED`** |

**Explicit Parity Statement:** The prohibited-action key parity issue across all 5 backend/frontend layers is **fully RESOLVED** (`22/22` exact match, verified programmatically in `test_central_22_key_prohibited_action_parity_across_all_layers`).

### 6.3 HTTP Contract, Payload Schema, Serialization, Tenant, Pagination & Correlation Reconciliation
- **`SEC-120-PAYLOAD-01` (`RESOLVED` in `79f20af`):** Replaced free-form `Dict[str, Any]` with `InvestigationPayloadDTO(ConfigDict(extra="forbid"))` allowing strictly `alert`, `events` (`<=200`), `detections` (`<=100`), `iocs` (`<=64`), `technique_ids` (`<=32`), `tactic_ids` (`<=14`), and `hunt_query` (`<=256`), validated recursively for depth/keys/list-size/secrets/identity-overrides/22-key prohibited actions/non-finite floats.
- **`SEC-120-SERIALIZE-01` (`RESOLVED` in `79f20af`):** `FlatSpecialistResultDTO` preserves scrubbed `summary`, `observed_events`, and non-confirmed IOCs on non-error `insufficient_evidence` (`error: null`) while stripping `deterministic_severity`, `suspected_behaviors`, `mitre_context`, and confirmed IOCs; all 5 failure statuses strip everything and guarantee non-null `error.code`.
- **Timeout Contract:** Unified `0.1 < timeout_seconds <= 45.0` across contracts, `HandoffStepSpec`, `InvestigationCreateRequestDTO`, and `agents-api.ts`; `ceiling_timeout_seconds -> max_timeout_seconds` mapped in `GET /api/v1/agents`.
- **Error Contract:** Non-null ASCII `error.code` (`err.code or err.category.value`) verified across backend & frontend.
- **HTTP Status Semantics (`PROVISIONAL` pending PO sign-off):** `200` (`completed`/`insufficient_evidence`/`partial_failure`), `503` (all unavailable), `504` (total timeout); `202` reserved provisionally for future async queue (NOT implemented); `207` Multi-Status rejected fail-closed.
- **Pagination:** `items`, `total`, `limit` (`1..100`, default `20`), `offset` (`0..10000`, default `0`), `has_more`, strict fail-closed validation, reset on tenant switch.
- **Correlation IDs:** Inbound `X-Request-ID` / `X-Correlation-ID` normalized via `normalize_correlation_id()`; outbound emits both headers + matching JSON `correlation_id`.
- **Admin Tenant Policy (`PROVISIONAL` pending PO sign-off):** Non-null server-verified `principal.tenant_id` required even for `admin` on `/api/v1/investigations*` (`HTTP 403` when absent; cross-tenant detail `HTTP 404` anti-IDOR); global read-only `GET /api/v1/agents` catalog remains non-tenant-scoped.

---

## 7. Persistence ADR Disposition (`ADR-P5-PERSIST-001`)

| Option | Current Implementation State | Advantages | Limitations | Security Implications | Required Approval | Final Disposition |
|---|---|---|---|---|---|---|
| **A: In-Memory Single-Process** | **Implemented** (`AgentRegistry`, `IdempotencyLedger` LRU `1024`, `InMemoryInvestigationStore` LRU `1024`) | Zero DDL, zero external failure modes, fast deterministic tests | Lost on restart, not shared across workers (`--workers 1` only), LRU eviction | Lowest surface; tenant-keyed dict lookup | None for isolated tests/dev | **`ACTIVE_DEFAULT_PROVISIONAL`** *(staging `--workers 1` only if ever mounted)* |
| **B: Optional Redis Ephemeral Store** | **NOT implemented** (ADR design only) | Reuses live Redis (`4.9ms`), multi-worker shared state, atomic `SET NX PX` idempotency, TTL | Volatile / flush drops history; orphan claim handling | Requires pre-write scrub, read-path `model_validate`, fail-closed `503` on outage (`SEC-120-PERSIST-01`) | PO approval | **`PROVISIONAL_DEFERRED`** |
| **C: PostgreSQL Migration `015+`** | **NOT created / NOT executed** | ACID durability, exact SQL pagination, compliance retention | Blocked by `SCH-71-01` (Migration `014`) & no-DDL rule | Requires `WHERE tenant_id = :t`, CHECK locks, retention/backup policy | PO + `SCH-71-01` resolution + DDL approval | **`PROVISIONAL_DEFERRED`** |

---

## 8. Combined Verification Results (`integration/day120-123` · Central DJ Host)

- **Central Host Environment:** Windows (`win32`), Python `3.11.7`, pytest `7.4.2`, Node `v25.6.0`, RAM `7,879.9 MB` total / `486.2–924.0 MB` free (`RAM-HOST-01` active). Skipped and deselected tests are **NEVER** counted as passed.

| Layer / Check | Exact Command (Summary) | Exit | Passed | Failed | Skipped / Deselected | Duration | Evidence Class |
|---|---|---:|---:|---:|---|---:|---|
| Bytecode Compile (`task-17547`) | `cd backend; ..\.venv\Scripts\python.exe -m compileall -q app main.py tests` | `0` | Clean | `0` | `0` | `<2s` | `STATIC` |
| **All 18 Phase 5 Suites (initial `task-17517`)** | `pytest <18 Phase 5 files> -k "not live" -v -rs --tb=short` | `1` | `125` | `1` *(test arg mismatch in new central test)* | `1` deselected (`test_day116_live_...`) | `69.86s` | `STATIC`/`MOCKED`/`FIXTURE` |
| Central Reconciliation Rerun (`task-17528` → `task-17537`) | `pytest tests/test_day120_123_central_integration.py -v -rs --tb=short` | `0` | **`5/5`** *(all 18 suites combined: **`126 passed, 1 deselected, 0 failed`**)* | `0` | `0` | `8.16s` | `STATIC`/`MOCKED`/`FIXTURE` |
| **17 Phase 3–4 Regression Suites (`task-17518`)** | `pytest <17 Phase 3–4 files> -k "not live and not hardware_guarded_3b and not small_model_llama32_1b and not staging_isolated_live" -q -rs --tb=short` | `0` | **`154`** | `0` | **`18` deselected** *(5 pre-existing `httpx._content.py:204` warnings)* | `93.68s` | `STATIC`/`MOCKED`/`FIXTURE`/`CONTROLLED_LOCAL_SERVER` |
| Frontend `tsc --noEmit` (`task-17520`) | `cd frontend; npx tsc --noEmit` | `0` | `0` errors | `0` | — | — | `STATIC` |
| Frontend `eslint` (`task-17520`) | `cd frontend; npm run lint` | `0` | `0` errors / `0` warnings | `0` | — | — | `STATIC` |
| Focused Phase 5 Jest (`task-17520`) | `npx jest --runInBand <7 Phase 5 pattern>` | `0` | **`4/4` suites (`17/17` tests)** *(3 unmatched legacy filenames)* | `0` | `0` | `39.593 s` | `MOCKED`/`FIXTURE` |
| **Full Uncached Jest (`task-17547`)** | `cd frontend; npm test -- --runInBand --no-cache` | `0` | **`97/97` suites (`692/692` tests)** *(`day116`: `7.162 s`)* | `0` | `0` | `255.974 s` | `MOCKED`/`FIXTURE` |
| **Next.js Production Build (`task-17547`)** | `cd frontend; npm run build` | `0` | **`19/19` static routes** (`10.4s` compile, `33.0s` TS, `2.0s` SSG) | `0` | — | `~46s` | `STATIC` |
| Docker Infra (`task-17519`) | `cd backend; ..\.venv\Scripts\python.exe verify.py` | `0` | **`4/4 OK`** (`pg 1198.51ms`, `redis 4.9ms`, `qdrant 60.91ms`, `kafka 7.51ms`) | `0` | — | `<5s` | `LIVE` |
| Qdrant Collections (`task-17519`) | `GET http://127.0.0.1:6333/collections` | `0` | `['autosoc_pranjal_day60_db64d514', 'autosoc_staging_demo_v1']` intact | `0` | — | `<1s` | `LIVE` |
| Ollama `/api/tags` (`task-17519`) | `GET http://127.0.0.1:11434/api/tags` | `0` | 4 models listed (`llama3.2:latest`, `all-minilm:latest`, `llama3.2:1b`, `nomic-embed-text:latest`) | `0` | Live embed/inference skipped (`486.2 MB` free) | `<5s` | `LIVE` (metadata only) / **`BLOCKED`** (inference) |
| Live Browser Investigation Execution | — | — | Routes unmounted (`HTTP 404`); Shreyash reported `LIVE` UI resilience only | — | — | — | **`BLOCKED`** |

---

## 9. Security and Governance Audit (`task-17519`, `PASS`)

| Governance Item | Required State | Verified Central Value | Status |
|---|---|---|---|
| Default OpenAPI paths | `44` | `44` | **`PASS`** |
| Phase 5 routes | Unmounted | Isolated in `endpoints/agents.py`; NOT in `main.py`/`router.py` | **`PASS`** |
| Six protected route probes | `6/6` `HTTP 404` | `6/6` `HTTP 404` (`GET /agents`, `GET/POST /investigations`, `GET /investigations/inv-123`, `POST /llm/context`, `POST /llm/generate-structured`) | **`PASS`** |
| `AGENTS_ROUTES_ENABLED` | `False` | Code default `False` & host `.env` `False` (blocked in `production`) | **`PASS`** |
| Default safety flags | All `False` | **`11/11` code defaults `False`** *(host `.env` has pre-existing `TI_ENABLED=True` per `ENV-71-01`; `9/10` host `.env` `False`)* | **`PASS`** |
| Migration `014` | Unexecuted | `13` untouched SQL files (`001–012` + unexecuted `014`) | **`PASS`** |
| Migration `015+` | Not created | None | **`PASS`** |
| Protected files | Untouched | Empty `git diff --stat 4cafedc HEAD` on `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/db/migrations`, `backend/app/llm`, `backend/main.py`, `backend/app/api/v1/router.py`, `backend/requirements.txt` | **`PASS`** |
| Prohibited dependencies | None | `PROH_IMPORTS=[]` (`openai`, `langgraph`, `langchain`, `langchain_core`, `shap`, `neo4j`) | **`PASS`** |
| Specialist outbound network imports | None | `SPEC_NET_IMPORTS=[]` | **`PASS`** |
| Canonical scheduler | One | `communication.py:execute_chained_handoff` only | **`PASS`** |
| Autonomous containment | Disabled | `22/22` keys blocked inbound & recursively | **`PASS`** |
| Advisory-only invariant | `True` | Locked `Literal[True]` across contracts & DTOs | **`PASS`** |
| Action authorization | `False` | Locked `Literal[False]` across contracts & DTOs | **`PASS`** |
| Offline MITRE catalog | `14` / `64` | `14` tactics / `64` curated techniques | **`PASS`** |
| Phase 6 & Days 124–126 | Not started | Zero files, plans, prompts, or branches created | **`PASS`** |
| Diff hygiene | Clean | `git diff --check 4cafedc HEAD` exit `0` | **`PASS`** |

---

## 10. Limitation-to-Test Traceability Matrix

| ID | Limitation / risk | Owning layer | Implemented control | Exact test | Central result | Evidence class | Status |
|---|---|---|---|---|---|---|---|
| 1 | Prohibited-action key parity | Shared (Core / HTTP / Specialist / FE) | Unified 22-key set across all 5 files (`79f20af`) | `test_central_22_key_prohibited_action_parity_across_all_layers` + `test_reconciled_keys_blocked_inbound_*` | `5/5` passed (`task-17537`) | `STATIC` / `MOCKED` | **`RESOLVED`** |
| 2 | Recursive prohibited-action scanning | Core / Supervisor / Specialist / HTTP | Bounded recursive dict/list/string scan (`SEC-117-03`, `GAP-121-01`, `s14`) | `test_sec_117_03_*`, `test_day122_nested_*`, `s14_recursive_*`, `s12_s14b_*` | All passed (`task-17517`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 3 | Nested secret scanning | Core / Specialist / HTTP / FE | `scrub_llm_error_message()` before clip + recursive output/handoff scans (`GAP-121-02`) | `s06a/b/c`, `test_day122_secret_leakage_*`, `day120-122` Jest | All passed (`task-17517`, `task-17547`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 4 | Tenant identity substitution | Core / Specialist / HTTP | Server-derived context + recursive nested `tenant_id` check (`GAP-121-04`, `s01`) | `s01_cross_tenant_nested`, `test_day122_cross_tenant_*`, `test_isolated_investigations_*` | All passed (`task-17517`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 5 | Actor-role substitution | Core / Specialist / HTTP | `ANALYST_OR_HIGHER_ROLES` + identity-override rejection (`s02`) | `s02_actor_role_and_context_substitution`, `test_day122_cross_tenant_*` | All passed (`task-17517`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 6 | Evidence-reference validation | Core / Specialist / HTTP / FE | Exact regex parity + 5 nested handoff surfaces + allowlist (`GAP-121-05`) | `s03a/b`, `test_sec_117_01_*`, `test_frontend_backend_evidence_ref_regex_parity_static` | All passed (`task-17517`) | `STATIC` / `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 7 | Specialist output size limits | Specialist / Handoff | `MAX_SPECIALIST_OUTPUT_BYTES = 131_072` (`s07`) | `s07_oversized_specialist_output`, `test_day122_malformed_oversized_*` | All passed (`task-17517`) | `MOCKED` | **`RESOLVED`** |
| 8 | Timeout boundaries | Core / HTTP / Specialist / FE | Unified `0.1 < timeout_seconds <= 45.0` + `max_timeout_seconds` | `test_sec_117_02_*`, `s10_s11_*`, `day120-122` Jest | All passed (`task-17517`, `task-17547`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 9 | Chain deadline exhaustion | Canonical Broker | Single monotonic deadline halts `chain_timeout_budget_exhausted` | `test_day122_invalid_evidence_refs_and_timeout_budget_exhaustion`, `s10_s11_*` | All passed (`task-17517`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 10 | Duplicate task and handoff IDs | Canonical Broker / HTTP | Upfront `ValueError` + unique `target_agents` (`422`) | `s10_s11_*`, `test_day122_duplicate_ids_*`, `test_isolated_post_*` | All passed (`task-17517`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 11 | Partial failure handling | Canonical Broker / HTTP / FE | `PARTIAL_FAILURE` + downstream skipping (`s13`) + UI honesty | `s13_partial_failure_*`, `test_day122_partial_and_total_*`, `day118`/`day120-122` Jest | All passed (`task-17517`, `task-17547`) | `MOCKED` / `FIXTURE` | **`RESOLVED`** |
| 12 | Error serialization | Core / HTTP / FE | Non-null ASCII `error.code` (`err.code or category.value`) | `test_sec_117_04_*`, `test_flatten_strips_*`, `day120-122` Jest | All passed (`task-17517`, `task-17547`) | `STATIC` / `MOCKED` | **`RESOLVED`** |
| 13 | Insufficient-evidence serialization | HTTP / Specialist (`SEC-120-SERIALIZE-01`) | Non-error `insufficient_evidence` keeps safe summary/non-confirmed IOCs, clears hypotheses/MITRE/severity | `test_sec_120_serialize_01_insufficient_evidence_vs_failure_stripping` | `5/5` passed (`task-17537`) | `STATIC` | **`RESOLVED`** |
| 14 | Admin tenant policy | HTTP / Auth | Non-null `tenant_id` required for `admin` on `/investigations*` (`403` / `404`) | `test_isolated_investigations_rbac_tenant_isolation_*` | Passed (`task-17517`) | `FIXTURE` | **`PARTIALLY RESOLVED`** *(enforced in isolated router; `PROVISIONAL` PO confirmation)* |
| 15 | Pagination consistency | HTTP / FE | Strict `limit`/`offset`/`total`/`has_more` + reset on tenant switch | `test_isolated_investigations_*`, `day120-122` Jest | All passed (`task-17517`, `task-17547`) | `FIXTURE` / `MOCKED` | **`RESOLVED`** |
| 16 | Correlation ID propagation | HTTP / FE | Dual `X-Request-ID`/`X-Correlation-ID` + body `correlation_id` echo | `test_isolated_get_agents_*`, `day120-122` Jest | All passed (`task-17517`, `task-17547`) | `FIXTURE` / `MOCKED` | **`RESOLVED`** |
| 17 | Structured payload validation | HTTP (`SEC-120-PAYLOAD-01`) | Allowlisted `InvestigationPayloadDTO(extra="forbid")` (`79f20af`) | `test_sec_120_payload_01_strict_allowlisted_payload_dto` | `5/5` passed (`task-17537`) | `STATIC` | **`RESOLVED`** |
| 18 | Idempotency & persistence limitations | Broker / ADR | `LEDGER-TRUTHY-118` verified; Option A in-memory (`max_entries=1024`) single-process only | `test_day122_duplicate_ids_*`, `ADR-P5-PERSIST-001` | Passed (`task-17517`) | `FIXTURE` | **`PARTIALLY RESOLVED`** *(Option B/C `PROVISIONAL`)* |
| 19 | Default-off route protection | Backend Config / App | `AGENTS_ROUTES_ENABLED=False` default, blocked in prod, unmounted (`44` paths / `404`) | `test_default_app_remains_44_paths_*`, `test_agents_routes_flag_*`, `task-17519` | Passed (`task-17517`, `task-17519`) | `STATIC` | **`RESOLVED`** |
| 20 | Live browser/backend execution gap | Shared / PO | Intentionally unmounted routes (`404`); Shreyash verified honest-`404` UI resilience only | `staging-phase5-investigations-agents-e2e.cjs` (dev-reported) + `task-17519` `404` probes | `404` (`BLOCKED` live execution) | **`BLOCKED`** | **`BLOCKED`** |
| 21 | `RAM-HOST-01` | Infra (Central Host) | `7,879.9 MB` total / `486.2–924.0 MB` free (`< 3,072 MB` safe 3.2B threshold) | `Win32_OperatingSystem` + deselected `test_day116_live_...` | `1` Phase 5 + `18` Phase 3–4 deselected | **`BLOCKED`** | **`BLOCKED`** |
| 22 | `ENV-89-01` | Infra (Pranjal Host) | `llama3.2:1b` & `nomic-embed-text:latest` absent on Pranjal host *(present on central host)* | Reported in Pranjal handover | `2` skipped on Pranjal host | **`BLOCKED`** | **`BLOCKED`** |
| 23 | Heuristic prompt-injection limitations | Specialist / Core / FE | Explicit `heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True` | `test_day122_s05_*`, `test_day116_scenario01/02` | All passed (`task-17517`) | `FIXTURE` | **`PARTIALLY RESOLVED`** *(permanent non-claim)* |

---

## 11. Blockers and Provisional Decisions

| ID | Description | Owner | Evidence | Impact | Required Decision | Status |
|---|---|---|---|---|---|---|
| `UNMOUNTED-PHASE5-ROUTES-01` | Phase 5 routers intentionally unmounted (`44` paths, `6/6` `404`) | PO + Tri-Party | `task-17519` probes | Live HTTP investigation E2E `BLOCKED` | Explicit PO approval for staging route flag mount | **`PROVISIONAL` / `BLOCKED`** |
| `ADR-P5-PERSIST-001` | Option A in-memory active; Option B (Redis) & Option C (SQL `015+`) deferred | PO + DJ | `Phase5_Persistence_ADR.md` | Non-durable single-process state (`--workers 1`) | Select Option A/B/C | **`PROVISIONAL`** |
| `P5-HTTP-STATUS-202-207` | `200` sync recommended; `202` async deferred; `207` rejected alt | PO + Tri-Party | `Phase5_HTTP_API_Contract_Proposal.md` | Async queue not built | Formal freeze sign-off | **`PROVISIONAL`** |
| `P5-ADMIN-TENANT-RULE` | `admin` requires explicit non-null `tenant_id` on `/investigations*` | PO + Pranjal | `agents.py` + `test_isolated_investigations_*` | Unassigned admins get `403` on investigations | Formal sign-off | **`PROVISIONAL`** |
| `RAM-HOST-01` | Central host `486.2–924.0 MB` free / `7,879.9 MB` total RAM | Infra / DJ | `task-17519` + preflight | Blocks live `3.2B`/embed verification on central host | Run live model suite on RAM-sufficient host | **`BLOCKED`** |
| `ENV-89-01` | Pranjal host missing `llama3.2:1b` & `nomic-embed-text:latest` | Pranjal / PO | Pranjal report | Those 2 probes skipped on Pranjal host | Separate approved pull if needed | **`BLOCKED`** |
| `SCH-71-01` | SQL Migration `014` approval-gated | PO | `13` untouched SQL files | Legacy tenant schema unchanged | Explicit DDL approval | **`BLOCKED`** |
| `ENV-71-01` | Central local host `.env` sets `TI_ENABLED=True` | Local Host | `task-17519` `HOST_ENV_FLAGS` | Host-specific only (`Settings(_env_file=None)` is `False`) | Keep isolated in env tests | Documented |

---

## 12. Git Completion and Repository State
- **Branch:** `integration/day120-123` *(do NOT merge into `develop` or `main`)*
- **Base:** `4cafedc035062f1f2c14790c6a5e1bd43da714de` (`develop`, `origin/develop`)
- **Integrated Commits on `integration/day120-123`:**
  - `abbd097` — `merge: integrate DJ Day 120-123` (`6698994`)
  - `7bea298` — `merge: integrate Pranjal Day 120-123` (`72d23ec`)
  - `615b508` — `merge: integrate Shreyash Day 120-123` (`689c889`)
  - `79f20af21349743a995c4c78cd495c1717d8e819` — `fix(integration): reconcile 22-key action parity, payload DTO, and insufficient_evidence serialization`
  - `47b5c5488bb8cd65ba73c7957f1b5063ce78741b` — `docs(integration): record Phase 5 Days 120-123 central integration report`
  - `551b44344a6c79de3b3f2ad0cec316b5876d065b` — `docs(integration): separate Day 120-123 developer reports to unique filenames`
  - Central report cross-reference update commit *(recorded in handover reply alongside live `origin` push verification)*
- **Untouched Branches:** `develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de`, `main @ d03c98fe3490931856c11e2d9af1d7a1b55541c8`, `feature/dj/day120-123 @ 6698994`, `origin/feature/pranjal/day120-123 @ 72d23ec`, `origin/feature/shreyash/day120-123 @ 689c889`, `security/google-api-key-remediation @ 689c889` (WIP safely in `stash@{0}`).
- **Unintegrated Changes:** None within Days 120–123 scope.

---

## 13. Final Acceptance Decision
**`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**

Evidence:
- All three developer branches (`6698994`, `72d23ec`, `689c889`) are cleanly integrated on `integration/day120-123` with zero unresolved conflicts and zero protected-file edits.
- Canonical single-scheduler ownership (`communication.py:execute_chained_handoff`) is verified programmatically across the entire Phase 5 codebase.
- All three critical cross-layer integration findings (**22/22 prohibited-action parity**, **`SEC-120-PAYLOAD-01`**, and **`SEC-120-SERIALIZE-01`**) are reconciled in `79f20af` and verified passing (`5/5` in `task-17537`).
- Combined central verification passed cleanly: `compileall` `0`, **18/18 Phase 5 backend suites** (`126 passed, 1 deselected, 0 failed`), **17/17 Phase 3–4 regression suites** (`154 passed, 18 deselected, 0 failed`), frontend `tsc` `0`, `eslint` `0`, focused Jest `4/4` (`17/17`), **full uncached Jest `97/97` (`692/692`)**, `next build` `19/19` static routes, `verify.py` `4/4 OK`, and full governance audit **`PASS`**.
- Remaining limitations (`UNMOUNTED-PHASE5-ROUTES-01`, `ADR-P5-PERSIST-001`, `P5-HTTP-STATUS-202-207`, `P5-ADMIN-TENANT-RULE`, `RAM-HOST-01`, `ENV-89-01`, `SCH-71-01`, and heuristic non-claim) are explicitly bounded, honestly classified, and **NOT** falsely represented as Project Owner approvals or live execution evidence.

---

## 14. Next-Batch Advisory Notes *(Days 124–126 — Strictly NOT Started / NOT Authorized)*

> **No Days 124–126 plans, prompts, branches, or code were created or authorized.** Wait for explicit Project Owner sign-off before proceeding.

1. **Project Owner Gate (Before Day 124):** Formally approve or revise (a) staging-only mounting behind `AGENTS_ROUTES_ENABLED=False`, (b) `ADR-P5-PERSIST-001` (Option A `--workers 1` vs Option B Redis vs Option C SQL `015+`), (c) `200`/`202`/`207` status rules, and (d) explicit `admin` `tenant_id` rule.
2. **Advisory Day 124:** Run direct Pranjal HTTP-layer adversarial tests against `build_unmounted_phase5_agents_router()` (now including `InvestigationPayloadDTO` & `SEC-120-SERIALIZE-01`) and capture OpenAPI schema fixtures for Shreyash.
3. **Advisory Day 125 (Only If PO Approves Staging Flag):** Wire `should_mount_phase5_agent_routes(settings)` in isolated staging only (keeping default `main.app` at `44` paths / `404`), and run live ephemeral Qdrant + `all-minilm:latest` tests on a RAM-sufficient host.
4. **Advisory Day 126:** Execute unintercepted live staging browser E2E (`fetchInterceptionUsed=false`, proving real `200`/`403`/`404`/`422`/`429` backend investigation execution), full regressions, governance audit, and Week 18/19 checkpoint.
