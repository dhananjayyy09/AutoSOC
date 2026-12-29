# AutoSOC Phase 5 — HTTP API Contract Proposal (`Week 18 · Day 120`)

- **Document Status:** **`PROPOSAL_PENDING_TRI_PARTY_AND_PO_SIGN_OFF`** *(NOT frozen for production mounting; zero routes mounted on `main.app`; `DEFAULT_OPENAPI_PATHS=44` preserved)*
- **Owner:** DJ *(Backend Architecture, Multi-Agent Orchestration, API Architecture & DevOps)*
- **Branch:** `feature/dj/day120-123`
- **Verified Starting Baseline:** `develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de` (descendant of accepted `integration/day117-119 @ 3806990a0c6e22ecb6e748799d9fc32e2192c866`, reconciliation `aba6352c129bce5b936a92ce853f0c4728340138`)
- **Cross-Developer Inputs Inspected (Read-Only):**
  - DJ: `backend/app/agents/{contracts,registry,supervisor,communication,integration}.py`, `docs/security/contracts/Phase5_Route_Readiness_And_Contract_Reconciliation.md`
  - Pranjal: `backend/app/agents/specialists/{contracts,handoff_security}.py`, `docs/security/contracts/Phase5_Specialist_Agent_Coordination_Contract.md`
  - Shreyash: `frontend/src/types/index.ts` (lines 2838–3190), `frontend/src/lib/agents-api.ts`, `frontend/src/lib/api.ts` (lines 240–241)
  - Existing API Infrastructure: `backend/app/auth/rbac.py`, `backend/app/core/rate_limit.py`, `backend/app/core/exceptions.py`, `backend/app/api/v1/endpoints/_phase3_common.py`, `backend/app/api/v1/endpoints/llm.py`
- **Coordination Gate:** Requires explicit review/sign-off from **Pranjal** (security/RBAC/specialist contract), **Shreyash** (frontend DTO parity), and **Project Owner** (route-mounting flag approval & persistence ADR) before mounting onto `main.app`.

---

## 1. Non-Negotiable Safety & Scope Invariants

1. Every Phase 5 HTTP response carries immutable `advisory_only: true` and `action_authorization_granted: false`.
2. Any untrusted-input report preserves explicit non-claim fields: `heuristic_only: true`, `can_guarantee_safety: false`, `treat_as_untrusted_data: true`.
3. Client-supplied tenant overrides (`tenant_id`, `tenant_override`, `requested_tenant_id`, `X-Tenant-ID`), actor overrides (`actor_id`, `actor_role`, `security_context`, `allow_live_ti_lookups`), and prohibited high-impact actions (`PROHIBITED_HIGH_IMPACT_ACTIONS`) are rejected fail-closed (`HTTP 422`).
4. Canonical execution flows exclusively through `AgentCommunicationBroker.execute_chained_handoff()` (sole scheduler) with automatic Pranjal `validate_upstream_result_for_handoff()` trust-gate verification on specialist-shaped results. No second scheduler is permitted.
5. `AGENTS_ROUTES_ENABLED` (proposed default `False`) MUST NOT mount routes on default `main.app` without explicit Project Owner authorization. Phase 6 explainability artifacts (reasoning-trace stores, cryptographic provenance graphs, SHAP) are strictly excluded.

---

## 2. Proposed Endpoints Summary

| Method & Path | RBAC Dependency | Rate Limit | Default `main.app` State | Approval Status |
|---|---|---|---|---|
| `GET /api/v1/agents` | `require_rate_limited_roles(*READ_ACCESS_ROLES)` | Per-user/IP (`WEEK7_RATE_LIMIT_PER_MINUTE`) | **UNMOUNTED (`HTTP 404`)** | `PROVISIONAL` |
| `GET /api/v1/investigations` | `require_rate_limited_roles(*READ_ACCESS_ROLES)` + explicit tenant | Per-user/IP | **UNMOUNTED (`HTTP 404`)** | `PROVISIONAL` |
| `POST /api/v1/investigations` | `require_rate_limited_roles(*ANALYST_OR_HIGHER_ROLES)` + explicit tenant (`read_only`/`service`/`agent` -> `403`) | Per-user/IP | **UNMOUNTED (`HTTP 404`)** | `PROVISIONAL` |
| `GET /api/v1/investigations/{investigation_id}` | `require_rate_limited_roles(*READ_ACCESS_ROLES)` + explicit tenant ownership (`404` on cross-tenant) | Per-user/IP | **UNMOUNTED (`HTTP 404`)** | `PROVISIONAL` |

*(No `DELETE`, `PATCH`, action-execution, or containment endpoints are proposed in Phase 5.)*

---

## 3. Resolution of All Seven Open Contract Decisions

| # | Contract Area | Proposed Wire Semantics | Alignment Check | Decision Status |
|---:|---|---|---|---|
| 1 | **Flat `specialist_results[]` serialization** | Flatten `AgentResultEnvelope` + `.data` into a `SpecialistTaskResponse`-compatible JSON object inside `specialist_results[]` (NOT raw nested `.data`). Map `task_id -> request_id`, `run_id -> investigation_id`. Always emit: `schema_version`, `request_id`, `investigation_id`, `agent_id`, `task_type`, `tenant_id`, `status` (specialist outcome: `completed`/`insufficient_evidence`/`unavailable`/`rejected`/`unsupported_task`/`timeout`/`error`), `evidence_sufficiency`, `advisory_only: true`, `action_authorization_granted: false`, `summary`, `deterministic_severity`, `observed_events`, `suspected_behaviors`, `ioc_findings`, `mitre_context`, `evidence_refs_used`, `untrusted_input_flags`, `error`, `duration_ms`, plus optional orchestrator telemetry `correlation_id`, `attempts`, `deduplicated`. On ANY non-completed failure/unavailable/timeout/rejected status, strip `summary` (`null`), `deterministic_severity` (`null`), and all finding/evidence arrays (`[]`). | Matches Pranjal `SpecialistTaskResponse` and Shreyash `normalizeSpecialistTaskResult()` verbatim. | `PROVISIONAL` *(pending Pranjal + Shreyash sign-off)* |
| 2 | **`max_timeout_seconds`** | In `GET /api/v1/agents`, map internal `RegisteredAgentEntry.ceiling_timeout_seconds` to wire field `max_timeout_seconds` (finite float in `(0.1, 45.0]`). Do NOT expose duplicate `ceiling_timeout_seconds` on the frozen response schema. Request `timeout_seconds` on `POST /api/v1/investigations` enforces strict `0.1 < timeout_seconds <= 45.0` (rejecting `bool`, `NaN`, `Inf`, `<= 0.1`, `> 45.0` with `HTTP 422`), clamped per specialist to `min(request_timeout, agent_ceiling_timeout)`. | Matches `SEC-117-02`, Pranjal `gt=0.1, le=45.0`, and Shreyash `MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE = 0.1`. | `PROVISIONAL` *(pending PO + tri-party sign-off)* |
| 3 | **Non-null `error.code`** | Every serialized `error` object (`SpecialistErrorInfo` / top-level error object) strictly requires non-empty ASCII `code` (`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`). Serializer enforces `err.code or err.category.value` as defense-in-depth on top of `SEC-117-04`. Completed results (`status == "completed"`) MUST emit `error: null`. | Matches `SEC-117-04`, Pranjal `SpecialistErrorInfo.code: str`, and Shreyash `SpecialistErrorInfo.code: string`. | `PROVISIONAL` *(enforced internally; wire freeze pending)* |
| 4 | **HTTP status semantics: `200`, `202`, `207`** | **Proposed primary rule:** Synchronous bounded execution on `POST /api/v1/investigations` returns **`HTTP 200 OK`** for `completed`, `insufficient_evidence`, and `partial_failure` runs (with exact lifecycle `status` field distinguishing `completed` vs `partial_failure` and per-specialist statuses inside `specialist_results[]`). Returns **`HTTP 503`** when ALL requested specialists/broker are `unavailable`, and **`HTTP 504`** when the entire run/chain times out (`status: "timeout"`). **`HTTP 202 Accepted`:** Reserved as **`PROVISIONAL`** for future asynchronous queued execution ONLY after a durable job store ADR is approved (NOT emitted by synchronous in-process execution). **`HTTP 207 Multi-Status`:** **NOT recommended** (recorded as `PROVISIONAL` rejected alternative) because `207` is WebDAV-oriented, complicates standard HTTP/proxy/frontend `response.ok` handling, and duplicates the structured `status="partial_failure"` + `specialist_results[]` contract. | Matches `frontend/src/lib/agents-api.ts` (`ApiClient.post` + `normalizeMultiAgentInvestigationRecord` computing `PartialFailureSummary`). | `PROVISIONAL` *(200 vs 202 vs 207 requires tri-party sign-off)* |
| 5 | **Pagination (`items`, `total`, `limit`, `offset`, `has_more`)** | `GET /api/v1/investigations` accepts ONLY strict integer query params `limit` (default `20`, range `1..100`) and `offset` (default `0`, range `0..10000`), rejecting unknown params, booleans, floats, and out-of-range values with `HTTP 422`. Response envelope returns: `items` (bounded array sorted deterministically newest-first by `created_at` then `investigation_id`), `total` (non-negative int count for the caller's tenant scope), `limit`, `offset`, `has_more` (`(offset + len(items)) < total`), and `correlation_id`. | Matches `_phase3_common.parse_pagination_params()` and Shreyash `MultiAgentInvestigationsListResult`. | `PROVISIONAL` *(pending tri-party sign-off)* |
| 6 | **`X-Correlation-ID` header & response body** | Inbound: accept `X-Request-ID` (preferred, existing `RequestLoggingMiddleware` standard) with fallback to `X-Correlation-ID`, validated/normalized via `normalize_correlation_id()`. Outbound: emit **both** `X-Request-ID` and `X-Correlation-ID` headers on every Phase 5 response (both headers are already allowed/exposed by `CORSMiddleware` in `backend/main.py`) AND echo the identical `correlation_id` field inside every Phase 5 JSON response body (`AgentsRegistryResponse`, `InvestigationRecordDTO`, `InvestigationListResponse`). Error responses include both headers and preserve sanitized `error.code` + `error.message` (zero raw traces/secrets). | Reconciles `backend/app/core/exceptions.py` (`CORRELATION_ID_HEADER = "X-Request-ID"`) with `frontend/src/lib/api.ts` (`x-request-id` → `x-correlation-id`) and `agents-api.ts`. | `PROVISIONAL` *(pending tri-party sign-off)* |
| 7 | **Explicit tenant policy for `admin`** | **`POST /api/v1/investigations` and `GET /api/v1/investigations*`:** Require a non-null, server-verified `principal.tenant_id` **even for `AuthRoleEnum.ADMIN`** (fail-closed `HTTP 403` with `error_code: "missing_principal_tenant"` when `principal.tenant_id is None`). Cross-tenant `GET /api/v1/investigations/{id}` returns **`HTTP 404`** (`detail: "Investigation not found"`) with zero existence oracle for ALL roles including `admin` — cross-tenant admin inspection requires an explicit future break-glass ADR and audit trail. **`GET /api/v1/agents`:** Global read-only catalog metadata (no tenant data), permitted for all `READ_ACCESS_ROLES`. Note: `soc_lead` remains quarantined as a backwards-compat literal inside Pranjal's specialist contract only; do NOT add `soc_lead` to `AuthRoleEnum`. | Strictly aligned with `build_security_context_from_principal()` (which already rejects `principal.tenant_id=None` for `admin`). Stricter than `GLOBAL_TENANT_SCOPE_ROLES` on `/knowledge/status`. | `PROVISIONAL` *(requires Pranjal + PO confirmation)* |

---

## 4. Complete Proposed HTTP Error Mapping

| HTTP Status | Condition | `error.category` / Response Shape | Headers |
|---:|---|---|---|
| `200` | Valid `GET` or sync `POST` (`completed`, `insufficient_evidence`, `partial_failure`) | Canonical DTO (`error: null` for `completed`; summary/per-step error for `partial_failure`) | `X-Request-ID`, `X-Correlation-ID` |
| `401` | Missing, malformed, expired, or unconfigured bearer JWT | `{"detail": "Authentication required"}` (`WWW-Authenticate: Bearer`) | `X-Request-ID`, `X-Correlation-ID` |
| `403` | Unauthorized role (`read_only`/`service`/`agent` on `POST`) or missing `principal.tenant_id` | `{"detail": "...", "error_code": "insufficient_permissions" \| "missing_principal_tenant"}` | `X-Request-ID`, `X-Correlation-ID` |
| `404` | (a) Unmounted route on default `main.app`; (b) unknown OR cross-tenant `investigation_id` | `{"detail": "Investigation not found"}` (no tenant existence oracle) | `X-Request-ID`, `X-Correlation-ID` |
| `413` | Request body exceeds `MAX_REQUEST_BODY_BYTES` | Handled by existing `RequestSizeLimitMiddleware` | `X-Request-ID`, `X-Correlation-ID` |
| `422` | Unknown query params, invalid pagination, invalid ASCII ID, bad `timeout_seconds`, bad `evidence_refs`, prohibited action, identity/tenant override, extra JSON fields | Standardized `validation_exception_handler` / `single_validation_error_response` (`message`, `errors[]`) | `X-Request-ID`, `X-Correlation-ID` |
| `429` | Rate limit exceeded (`require_rate_limited_roles`) | `{"detail": "Rate limit exceeded"}` | `Retry-After`, `X-Request-ID`, `X-Correlation-ID` |
| `503` | All specialists/broker unavailable or disabled (or feature gate explicitly disabled on isolated app) | Sanitized `detail`, `error_code`, `error` (`retryable: true`) | `X-Request-ID`, `X-Correlation-ID` |
| `504` | Total investigation execution timed out | Sanitized `detail`, `error_code: "investigation_timeout"`, `error` (`retryable: true`) | `X-Request-ID`, `X-Correlation-ID` |
| `500` | Unexpected internal error | Generic sanitized `detail` (zero stack traces, raw inputs, or secrets) | `X-Request-ID`, `X-Correlation-ID` |

---

## 5. Wire Examples (`PROVISIONAL` Schemas)

### 5.1 `GET /api/v1/agents` → `200 OK`
```json
{
  "agents": [
    {
      "agent_id": "agent.security.triage",
      "display_name": "Alert Triage Specialist",
      "supported_task_type": "alert_triage",
      "supported_task_types": ["alert_triage"],
      "status": "available",
      "enabled": true,
      "default_timeout_seconds": 10.0,
      "max_timeout_seconds": 30.0,
      "advisory_only": true,
      "action_authorization_granted": false,
      "last_checked_at": "2026-12-29T13:30:00Z",
      "diagnostic_message": null
    }
  ],
  "enabled": true,
  "diagnostic_code": "ok",
  "message": "Registered Phase 5 specialist agents",
  "checked_at": "2026-12-29T13:30:00Z",
  "correlation_id": "req-120-example",
  "error": null
}
```

### 5.2 `POST /api/v1/investigations` (Request)
```json
{
  "title": "Suspicious PowerShell execution triage",
  "summary": "Review encoded PowerShell command telemetry linked to alert-42.",
  "target_agents": ["agent.security.triage", "agent.security.mitre_context"],
  "alert_id": "alert-42",
  "evidence_refs": ["alert:alert-42", "event:ev-100"],
  "timeout_seconds": 15.0,
  "idempotency_key": "inv-run-key-01"
}
```
*(Note: `extra="forbid"`. Optional `payload` / `mode` fields for chained handoff vs independent fan-out remain `PROVISIONAL` — default execution is strictly bounded `execute_chained_handoff()` with canonical trust gate; `target_agents` capped at `MAX_HANDOFF_STEPS = 6` in chained mode and `MAX_AGENT_TASKS_PER_RUN = 16` overall.)*

### 5.3 `GET /api/v1/investigations?limit=20&offset=0` → `200 OK`
```json
{
  "items": [],
  "total": 0,
  "limit": 20,
  "offset": 0,
  "has_more": false,
  "correlation_id": "req-120-list",
  "error": null
}
```

### 5.4 `POST /api/v1/investigations` / `GET /api/v1/investigations/{id}` → `200 OK` (Flat `specialist_results[]`)
```json
{
  "investigation_id": "inv-a1b2c3d4e5f6",
  "request_id": "req-120-post",
  "correlation_id": "req-120-post",
  "tenant_id": "tenant-alpha",
  "title": "Suspicious PowerShell execution triage",
  "status": "completed",
  "advisory_only": true,
  "action_authorization_granted": false,
  "alert_id": "alert-42",
  "incident_id": null,
  "requested_agents": ["agent.security.mitre_context"],
  "specialist_results": [
    {
      "schema_version": "1.0.0",
      "request_id": "inv-a1b2c3d4e5f6-s0",
      "investigation_id": "inv-a1b2c3d4e5f6",
      "agent_id": "agent.security.mitre_context",
      "task_type": "mitre_context_retrieval",
      "tenant_id": "tenant-alpha",
      "status": "completed",
      "evidence_sufficiency": "sufficient",
      "advisory_only": true,
      "action_authorization_granted": false,
      "summary": "Matched ATT&CK technique T1059.001.",
      "deterministic_severity": null,
      "observed_events": [],
      "suspected_behaviors": [],
      "ioc_findings": [],
      "mitre_context": [],
      "evidence_refs_used": ["mitre:T1059.001"],
      "untrusted_input_flags": {
        "scanned_fields_count": 1,
        "injection_detected": false,
        "attack_categories": [],
        "secret_redacted": false,
        "control_or_bidi_stripped": false,
        "delimiters_neutralized": false,
        "heuristic_only": true,
        "can_guarantee_safety": false,
        "treat_as_untrusted_data": true
      },
      "error": null,
      "duration_ms": 1.25,
      "correlation_id": "req-120-post",
      "attempts": 1,
      "deduplicated": false
    }
  ],
  "summary": "Matched ATT&CK technique T1059.001.",
  "error": null,
  "created_at": "2026-12-29T13:30:00Z",
  "updated_at": "2026-12-29T13:30:00Z",
  "completed_at": "2026-12-29T13:30:00Z"
}
```

---

## 6. Unresolved Items Explicitly Marked `PROVISIONAL`

1. Formal tri-party sign-off on `200` (`status="partial_failure"`) vs `202` async queue vs rejected `207`.
2. Formal confirmation from Pranjal & Project Owner on `admin` requiring an explicit `tenant_id` (no cross-tenant global read on `/api/v1/investigations*`).
3. Structured `payload` sub-schema for `POST /api/v1/investigations` (currently accepts optional bounded `events`/`detections`/`iocs`/`technique_ids`/`tactic_ids` passthrough subject to `AgentTaskEnvelope` & specialist validation, pending Day 121–122 security review).
4. Multi-worker durability & persistence backend selection (see [Phase5_Persistence_ADR.md](../architecture/Phase5_Persistence_ADR.md)).
5. Explicit Project Owner approval to register `AGENTS_ROUTES_ENABLED=False` gating inside `backend/main.py` (NOT performed in Days 120–123).

---

## 7. Contract-to-Implementation Traceability (Day 121 Isolated Module)

| Contract Requirement | Target Isolated Module *(NOT Mounted in `main.app`)* | Verification Coverage |
|---|---|---|
| Strict Pydantic DTOs (`extra="forbid"`, non-null `error.code`, `> 0.1..45.0s` timeout, flat `specialist_results[]`) | `backend/app/agents/http_contracts.py` | `backend/tests/test_day121_isolated_phase5_routers.py` |
| Unmounted routers (`GET /agents`, `GET/POST /investigations`, `GET /investigations/{id}`), auth/RBAC, rate limits, cross-tenant `404`, `X-Request-ID` + `X-Correlation-ID` | `backend/app/api/v1/endpoints/agents.py` (`build_unmounted_phase5_agents_router()`) | `backend/tests/test_day121_isolated_phase5_routers.py` |
| Route-flag safety gate (`AGENTS_ROUTES_ENABLED: bool = False` default; forbidden in `production`; never mounted in `main.py`) | `backend/app/core/config.py` + `should_mount_phase5_agent_routes()` | Default-app `44` paths + `404` probes + `Settings` validator tests |
