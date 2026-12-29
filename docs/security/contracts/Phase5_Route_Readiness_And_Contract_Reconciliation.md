# AutoSOC Phase 5 — Route-Readiness & Cross-Developer Contract Reconciliation Record
## Day 117 Deliverable (`feature/dj/day117-119` · No Unapproved Routes Mounted)

- **Owner:** DJ *(Backend Architecture, Orchestration & Infrastructure)*
- **Verified Starting Baseline:** `integration/day113-116 @ c8def73b040752bad02c85df954080f3f0df31c9` (contains `439f71f8f1dd6e14160b39e347fc6dc65e57a6a8` and accepted Phase 4 `131f519df453212b25a43bedde3671e69b148a3c`)
- **Cross-Developer Inputs Inspected (Read-Only):**
  - DJ: `backend/app/agents/{contracts,lifecycle,registry,supervisor,communication,integration}.py`
  - Pranjal: `backend/app/agents/specialists/contracts.py`, `docs/security/contracts/Phase5_Specialist_Agent_Coordination_Contract.md`
  - Shreyash: `frontend/src/types/index.ts` (lines 2838–3145), `frontend/src/lib/agents-api.ts`
  - Existing Backend API Infra: `backend/app/auth/rbac.py`, `backend/app/core/rate_limit.py`, `backend/app/api/v1/endpoints/_phase3_common.py`, `backend/app/api/v1/endpoints/knowledge.py`
- **Status:** `CONTRACT_RECONCILIATION_RECORDED_ROUTES_UNMOUNTED` *(zero routes mounted; `DEFAULT_OPENAPI_PATHS=44` preserved)*

---

## 1. Eleven-Point Contract Reconciliation Matrix (DJ ↔ Pranjal ↔ Shreyash)

| # | Contract Area | DJ Orchestration | Pranjal Specialists | Shreyash Frontend | Gap / Alignment Finding | Required Decision Before Route Mount |
|---:|---|---|---|---|---|---|
| 1 | **Task Identifiers** | `AgentTaskEnvelope.task_id` / `AgentResultEnvelope.task_id` (`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`) | `SpecialistTaskRequest.request_id` / `SpecialistTaskResponse.request_id` (same regex) | `SpecialistTaskResultRecord.request_id` (`STRICT_ASCII_ID_RE`, same regex) | Mapped cleanly 1:1 in `build_real_specialist_adapter()` | Freeze external HTTP JSON field name as `request_id` per specialist item |
| 2 | **Investigation Identifiers** | `AgentTaskEnvelope.run_id` / `InvestigationRunSummary.run_id` | `SpecialistTaskRequest.investigation_id` / `SpecialistTaskResponse.investigation_id` | `MultiAgentInvestigationRecord.investigation_id` / `SpecialistTaskResultRecord.investigation_id` | Mapped cleanly 1:1 in `build_real_specialist_adapter()` | Expose `investigation_id` externally in HTTP DTO; map to `run_id` internally |
| 3 | **Agent Identifiers** | `SpecialistAgentIdEnum` (6 canonical IDs) | `SpecialistAgentIdEnum` (6 canonical IDs) | `SpecialistAgentId` (6 canonical IDs) | **Exact 1:1 match** | None |
| 4 | **Tenant Identifiers** | `validate_strict_tenant_id(allow_none=False)` on envelope + principal | `InvestigationSecurityContext.tenant_id` (server-derived only) | Never sends tenant override header; nullable display field on records | **Aligned.** Note: `build_security_context_from_principal()` requires non-null `tenant_id` even for `admin` (stricter than `GLOBAL_TENANT_SCOPE_ROLES` on `/knowledge/status`) | Confirm whether `admin` must always operate under an explicit assigned tenant on `/api/v1/investigations` |
| 5 | **Correlation Identifiers** | `correlation_id` propagated end-to-end across envelopes, run summary, and chained handoffs | Not carried separately (`request_id` only) | Uses `ApiError.correlationId` from `X-Correlation-ID` response header | **Gap for future HTTP DTO:** response header must reuse `_phase3_common.correlation_headers()` (`X-Correlation-ID`) and optionally echo `correlation_id` in envelope | Confirm body field vs header-only `X-Correlation-ID` |
| 6 | **Authenticated Actor Info** | `AuthenticatedPrincipal` (`user_id`, `username`, `role`, `tenant_id`, `is_active`); allows `ANALYST_OR_HIGHER_ROLES` | `InvestigationSecurityContext` (`actor_id`, `actor_role in {"analyst","senior_analyst","soc_lead","admin"}`, `allow_live_ti_lookups=False`) | `AuthRole` (`admin`, `senior_analyst`, `analyst`, `read_only`); restricts `read_only` from submission | **Aligned.** `soc_lead` remains backwards-compat literal in Pranjal's contract only; canonical role is `senior_analyst` (do NOT add `soc_lead` to `AuthRoleEnum`) | Confirm `GET` allows `READ_ACCESS_ROLES` and `POST` allows `ANALYST_OR_HIGHER_ROLES` (returning `403` for `read_only`) |
| 7 | **Timeout Representation** | `AgentExecutionLimits.timeout_seconds` (`> 0.0, <= 45.0`); `RegisteredAgentEntry.ceiling_timeout_seconds` | `SpecialistTaskRequest.timeout_seconds` (`> 0.1, <= 45.0`); `InvestigationSecurityContext.max_timeout_seconds` (`> 0.1, <= 45.0`) | `timeout_seconds` (`[0.1, 45.0]`); `RegisteredAgentSummary.max_timeout_seconds`; `DEFAULT_AGENT_EXECUTION_TIMEOUT_MS = 45_000` | **Two subtle differences caught:** (a) DJ registry field is `ceiling_timeout_seconds`, frontend expects `max_timeout_seconds`; (b) DJ allows `(0.0, 0.1]`, while Pranjal requires `> 0.1` (values `<= 0.1` fail closed at adapter) | Map `ceiling_timeout_seconds -> max_timeout_seconds` in `GET /api/v1/agents` DTO; enforce `0.5 <= timeout_seconds <= 45.0` (or `> 0.1`) at HTTP boundary |
| 8 | **Lifecycle State** | 8 statuses (`pending`, `running`, `completed`, `partial_failure`, `failed`, `unavailable`, `timeout`, `cancelled`) | 7 specialist outcomes (`completed`, `insufficient_evidence`, `unavailable`, `rejected`, `unsupported_task`, `timeout`, `error`) | Identical 8 lifecycle + 7 specialist outcomes | **Exact 1:1 match** (`insufficient_evidence` maps to lifecycle `completed` with `data.specialist_status="insufficient_evidence"`) | None |
| 9 | **Partial-Failure Representation** | `InvestigationRunSummary` (`total_tasks`, `completed_tasks`, `failed_tasks`, `deduplicated_tasks`, `status=partial_failure`, `results`) | Per-specialist `status` + `evidence_sufficiency` | Computes `PartialFailureSummary` (`is_partial_failure`, `empty_count`, `unavailable_count`, `failed_count`, `timed_out_count`, `rejected_count`, `failed_agent_ids`, `unavailable_agent_ids`) | **Gap for future HTTP DTO:** async vs sync HTTP status (`200` vs `202` vs `207`) not frozen | Freeze HTTP status code (`200` with `status="partial_failure"` vs `207`) and pagination wrapper (`items`/`total`) |
| 10 | **Specialist Result Payload** | `AgentResultEnvelope` nests specialist arrays inside `.data` (`observed_events`, `suspected_behaviors`, `ioc_findings`, `mitre_context`, `evidence_refs_used`, `untrusted_input_flags`, `deterministic_severity`) | Flat `SpecialistTaskResponse` model | `normalizeSpecialistTaskResult()` expects **flat** `SpecialistTaskResponse` fields inside `specialist_results[]` | **Major serializer requirement caught:** Future HTTP serializer MUST flatten `AgentResultEnvelope.data` + envelope metadata into flat `SpecialistTaskResponse`-compatible JSON objects (NOT raw nested `.data`) | Freeze flat `specialist_results[]` response schema before mounting `/api/v1/investigations` |
| 11 | **Error Response Structure** | `AgentErrorInfo` (`category`, `message`, `retryable`, `code: Optional[str]`) | `SpecialistErrorInfo` (`category`, `code: str` required, `message`, `retryable`) | `SpecialistErrorInfo` (`category`, `code: string` required, `message`, `retryable`) | **Minor gap caught:** DJ `AgentErrorInfo.code` is optional (`None` allowed), whereas Pranjal & Shreyash require non-empty `code` | Serializer must always populate `code = err.code or err.category.value` |

*(Evidence Ref Regex: Already aligned verbatim in `439f71f` — `^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$` — verified by `test_frontend_backend_evidence_ref_regex_parity_static`.)*

---

## 2. Existing Infrastructure Readiness for Proposed Routes (Verification Only — NOT Mounted)

| Proposed Route | Required Auth / RBAC Dependency | Rate-Limit & Validation Helpers Available | Current Status |
|---|---|---|---|
| `GET /api/v1/agents` | `require_rate_limited_roles(*READ_ACCESS_ROLES)` (`401`/`403`/`429`) | `_phase3_common.correlation_headers`, `reject_unknown_query_params` | **UNMOUNTED (`HTTP 404`)** |
| `GET /api/v1/investigations` | `require_rate_limited_roles(*READ_ACCESS_ROLES)` + explicit tenant filter | `_phase3_common.parse_strict_query_int`, `reject_unknown_query_params`, `correlation_headers` | **UNMOUNTED (`HTTP 404`)** |
| `POST /api/v1/investigations` | `require_rate_limited_roles(*ANALYST_OR_HIGHER_ROLES)` (`read_only` -> `403`) + `build_security_context_from_principal()` | `AgentTaskEnvelope` + `validate_specialist_output()` + `execute_chained_handoff()` + `single_validation_error_response` | **UNMOUNTED (`HTTP 404`)** |
| `GET /api/v1/investigations/{id}` | `require_rate_limited_roles(*READ_ACCESS_ROLES)` + tenant ownership check (`404` on cross-tenant) | Strict ASCII ID validation + `correlation_headers` | **UNMOUNTED (`HTTP 404`)** |

---

## 3. Explicit Missing Prerequisites Blocking Route Mounting

1. **Project Owner approval** to expand `DEFAULT_OPENAPI_PATHS=44` and mount Phase 5 routers (optionally behind a default-`False` feature flag such as `AGENTS_ROUTES_ENABLED`).
2. **Cross-team DTO freeze** (DJ + Pranjal + Shreyash) resolving items `#1`, `#2`, `#4`, `#5`, `#7`, `#9`, `#10`, and `#11` above (especially flat `specialist_results[]`, `max_timeout_seconds`, non-null `error.code`, and `200`/`202`/`207` semantics).
3. **Persistence / multi-worker architecture ADR:** `AgentRegistry` and `IdempotencyLedger` (`max_entries=1024`) remain single-process in-memory; investigations have no SQL table or approved migration (Migration `014` remains gated under `SCH-71-01`).
4. **Route implementation + security/E2E verification:** Author router module only after items 1–3, attach `require_rate_limited_roles`, and verify `401`/`403`/`404`/`422`/`429`/`503`/`504` plus live Edge CDP browser E2E.

---

## 4. Day 120 Specialist Security Review (Pranjal)

- **Reviewer:** Pranjal *(Security Specialist Agents, Threat Intelligence, IOC, MITRE ATT&CK & Adversarial QA — `feature/pranjal/day120-123`)*
- **Proposals Reviewed (Read-Only):** `Phase5_HTTP_API_Contract_Proposal.md` (`origin/feature/dj/day120-123`) & `Phase5_Persistence_ADR.md` (`ADR-P5-PERSIST-001`)
- **Full Security Requirements Document:** [Phase5_Specialist_HTTP_Security_Requirements.md](./Phase5_Specialist_HTTP_Security_Requirements.md)
- **Review Summary (`PROVISIONAL` — Does NOT independently freeze DTOs or authorize mounting):**
  1. **Concur:** Non-null ASCII `error.code` (`SEC-117-04`), synchronous `200` (`completed`/`insufficient_evidence`/`partial_failure`) + `503`/`504` with `207` rejected and `202` deferred, strict tenant-scoped pagination (`limit 1..100`, `offset 0..10000`, `total` scoped strictly to caller tenant), dual `X-Request-ID`/`X-Correlation-ID` + body echo, and **explicit non-null `tenant_id` requirement even for `AuthRoleEnum.ADMIN`** (`403` missing tenant, `404` cross-tenant anti-IDOR).
  2. **Security Disagreements & Concrete Resolutions Recorded:**
     - `SEC-120-ACTION-01` (`P5-ACTION-KEY-PARITY`): Expanded Pranjal specialist `_FORBIDDEN_ACTION_REQUEST_KEYS` on Day 121 to the full `22`-key union matching DJ's `PROHIBITED_HIGH_IMPACT_ACTIONS` + `_EXTENDED_FORBIDDEN_ACTION_KEYS` and Shreyash's client validation.
     - `SEC-120-PAYLOAD-01`: Require a strict `extra="forbid"` allowlisted `InvestigationPayloadDTO` sub-schema before unfreezing free-form `payload` passthrough on `POST /api/v1/investigations`.
     - `SEC-120-SERIALIZE-01`: Separate legitimate non-error `insufficient_evidence` (`error: null`) from failure/unavailable states (`rejected`/`unsupported_task`/`unavailable`/`timeout`/`error`), stripping `summary`, `deterministic_severity`, and ALL finding/evidence arrays (`[]`) on failure/unavailable states.
     - `SEC-120-PERSIST-01`: Require pre-write validation/redaction, mandatory fail-closed re-validation on read (`advisory_only=True`, `action_authorization_granted=False`, tenant equality), and fail-closed `503` idempotency behavior during Redis outages if Option B is ever approved.
  3. **Preserved Boundaries:** Sole canonical scheduler `AgentCommunicationBroker.execute_chained_handoff()`, specialist trust gate `validate_upstream_result_for_handoff()`, `131,072`-byte output cap, `14`/`64` offline MITRE catalog, `heuristic_only=True` / `can_guarantee_safety=False` / `treat_as_untrusted_data=True`, and unmounted Phase 5 routes (`DEFAULT_OPENAPI_PATHS=44`).
