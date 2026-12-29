# AutoSOC Phase 5 — Frontend API Compatibility & Contract Review (`Week 18 · Day 120`)

- **Owner:** Shreyash *(Frontend Engineering, TypeScript DTOs, Multi-Agent API Client, UX, Accessibility & Browser QA)*
- **Branch:** `feature/shreyash/day120-123`
- **Verified Starting Baseline:** `develop` / `origin/develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de` (`merge: integrate Day 117-119 into develop`, descendant of accepted `integration/day117-119 @ 3806990` and reconciliation `aba6352`)
- **Backend Proposal Reviewed (Read-Only):** `origin/feature/dj/day120-123 @ 6698994` — `docs/security/contracts/Phase5_HTTP_API_Contract_Proposal.md`, `backend/app/agents/http_contracts.py`, `backend/app/api/v1/endpoints/agents.py`
- **Specialist Contract Cross-Checked:** `backend/app/agents/specialists/contracts.py` (`PROPOSED_SHARED_CONTRACT_V1`) & `docs/security/contracts/Phase5_Specialist_Agent_Coordination_Contract.md`
- **Document Status:** **`FRONTEND_COMPATIBILITY_REVIEW_COMPLETE_ROUTES_UNMOUNTED`** *(zero backend routes mounted; `DEFAULT_OPENAPI_PATHS=44` preserved; live backend investigation execution remains `BLOCKED`)*

---

## 1. Compatibility Review Across All Seven Open Contract Decisions

| # | Contract Area | DJ Proposal (`http_contracts.py` / `agents.py`) | Shreyash Frontend (`types/index.ts` / `agents-api.ts`) | Compatibility Finding & Action | Status |
|---:|---|---|---|---|---|
| 1 | **Flat `specialist_results[]` serialization** | Flattens `AgentResultEnvelope` + `.data` into `FlatSpecialistResultDTO` (`task_id -> request_id`, `run_id -> investigation_id`). Strips `summary`, `deterministic_severity`, and all finding/evidence arrays on non-completed failures. | `normalizeSpecialistTaskResult()` expects flat `SpecialistTaskResponse`-shaped objects, accepts `task_id`/`run_id` read aliases only as defensive fallback, and strips summary/severity/arrays on failure/unavailable/timeout/rejected statuses. | **Compatible.** Frontend additionally fails closed if ANY nested specialist item is malformed, claims `advisory_only: false`, or claims `action_authorization_granted: true`. | `ALIGNED_PROVISIONAL` *(pending tri-party & PO sign-off)* |
| 2 | **`max_timeout_seconds` & timeout bounds** | `GET /api/v1/agents` maps `ceiling_timeout_seconds -> max_timeout_seconds` (`(0.1, 45.0]`), omits duplicate `ceiling_timeout_seconds`. `POST /api/v1/investigations` enforces strict `0.1 < timeout_seconds <= 45.0` (rejecting bool, NaN, Inf, `<= 0.1`, `> 45.0`). | `RegisteredAgentSummary.max_timeout_seconds` reads `max_timeout_seconds` (retaining `ceiling_timeout_seconds` defensive fallback for legacy tests). `validateInvestigationTaskSubmission()` enforces strict `timeout_seconds > 0.1 && <= 45.0` (rejecting `0.1`, `0`, negatives, `> 45.0`, NaN, Inf, non-numbers). | **Compatible.** Notice: `RegisteredAgentDTO` validates `default_timeout_seconds` and `max_timeout_seconds` strictly `> 0.1 && <= 45.0`; frontend aligns identically (`MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE = 0.1`, `MAX_AGENT_TIMEOUT_SECONDS = 45.0`). | `ALIGNED_PROVISIONAL` |
| 3 | **Non-null `error.code`** | `Phase5ErrorDTO` guarantees non-empty ASCII `code` (`err.code or err.category.value`, fallback `"internal_error"`); `completed` results emit `error: null`. | `sanitizeAgentErrorInfo()` validates ASCII `code` (`STRICT_ASCII_ID_RE`), falling back deterministically to `category` (or `"internal_error"` if invalid). `normalizeSpecialistTaskResult()` and `normalizeMultiAgentInvestigationRecord()` reject `completed + error`. | **Compatible.** | `ALIGNED_PROVISIONAL` |
| 4 | **`200`, `202`, `207` HTTP status semantics** | Synchronous `POST /api/v1/investigations` returns `200 OK` for `completed`, `insufficient_evidence`, and `partial_failure`; `503` when ALL requested specialists/broker are `unavailable`; `504` when entire run times out (`status="timeout"`). `202 Accepted` reserved strictly for future async queue ADR. `207 Multi-Status` rejected (not recommended). | `resolveInvestigationHttpStatusSemantics()` enforces exact proposed semantics: `200` allows `completed`/`partial_failure`/`insufficient_evidence` (and in-progress), `202` accepted **only** as provisional async in-progress (`pending`/`running` — never misrepresented as `completed`), and `207` fails closed as unexpected/unsupported. | **Compatible — Provisional.** Frontend does NOT invent live `202` or `207` backend capabilities while routes remain unmounted. | `PROVISIONAL_AWAITING_SIGN_OFF` |
| 5 | **Pagination (`items`, `total`, `limit`, `offset`, `has_more`)** | `GET /api/v1/investigations` accepts ONLY `limit` (`1..100`, default `20`) and `offset` (`0..10000`, default `0`). Returns `{ items, total, limit, offset, has_more, correlation_id, error }`. | `fetchInvestigationsListProvisional()` sends strictly validated `limit`/`offset`, **fails closed** on malformed pagination types/values (`total < 0`, `limit < 1 || > 100`, `offset < 0 || > 10000`, non-boolean `has_more`, or `offset + items.length > total`), and tolerates absent optional fields in minimal fixtures. Dashboard provides manual Previous/Next pagination controls reset to `offset=0` on tenant/session switch. | **Hardened Day 121.** | `ALIGNED_PROVISIONAL` |
| 6 | **`X-Correlation-ID` header & body behavior** | Accepts inbound `X-Request-ID` (preferred) or `X-Correlation-ID`; emits **both** `X-Request-ID` and `X-Correlation-ID` response headers AND `correlation_id` in JSON body (`backend/main.py` CORS already allows and exposes both headers plus `Retry-After`). | `api.ts::extractSafeCorrelationId()` reads `x-request-id` then `x-correlation-id` on errors. Day 121 propagates safe validated `correlation_id` (ASCII `^[A-Za-z0-9._-]{1,64}$` / `STRICT_ASCII_ID_RE`) on registry, list, detail, and submit responses AND error banners, plus optional safe outbound `X-Correlation-ID` forwarding on retry/request when explicitly provided. | **Compatible.** Invalid control-char or oversized correlation IDs are rejected silently without throwing or rendering raw text. | `ALIGNED_PROVISIONAL` |
| 7 | **Explicit tenant policy for `admin`** | `_require_explicit_principal_tenant()` enforces non-null valid `tenant_id` on `/api/v1/investigations*` **even for `AuthRoleEnum.ADMIN`** (`HTTP 403` when missing/invalid). Cross-tenant `GET /api/v1/investigations/{id}` returns `HTTP 404` (never leaks existence). | Frontend NEVER sends `X-Tenant-ID`, `tenant_id`, `tenant_override`, or `requested_tenant_id`. All scope state clears on tenant/user/session change, in-flight requests abort, logout strips `investigationId`/`agent_id` from `/login?next=...`, and `HTTP 403` renders `Access Denied (HTTP 403)` without clearing valid operator sessions. | **Compatible.** Confirming explicit tenant policy for `admin` in central sign-off avoids surprising `403` for unassigned admin accounts. | `PROVISIONAL_AWAITING_SIGN_OFF` |

---

## 2. Additional Contract Parity Alignment Identified in Day 120 Review

1. **Action-Key Parity (`P5-ACTION-KEY-PARITY` flagged by DJ):** DJ's `http_contracts.py` introduced `_EXTENDED_FORBIDDEN_ACTION_KEYS` (`isolate_host`, `quarantine_host`, `close_incident`, `delete_event`, `execute_shell`, `run_command`, `soar_playbook`, `containment_action`, `action_authorization_granted`). Shreyash incorporates all 9 extended keys into `frontend/src/lib/agents-api.ts` (`EXTENDED_FORBIDDEN_ACTION_KEYS`) and `HIGH_IMPACT_ACTION_DIRECTIVE_RE` on Day 121 so client-side validation blocks them consistently before dispatch (backend remains authoritative).
2. **Target Agent Uniqueness & Chain Step Ceiling:** DJ's `InvestigationCreateRequestDTO` rejects duplicate `target_agents` (`HTTP 422`) and caps `target_agents` at `MAX_HANDOFF_STEPS = 6`. Frontend `validateInvestigationTaskSubmission()` is updated on Day 121 to reject duplicate `target_agents` and `target_agents.length > 6` rather than silently deduplicating.
3. **Inline Secret Scanning Parity:** Client-side submission validator rejects inline `sk-`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `github_pat_`, `AKIA`, `AIza`, `xox*`, `glpat-`, 3-part JWTs, `Bearer`/`Basic`, and PEM private key markers matching DJ's `_INLINE_SECRET_RE`.
4. **Optional `payload` Sub-Schema (Unresolved Provisional):** DJ's `InvestigationCreateRequestDTO.payload` currently allows optional bounded `events`/`detections`/`iocs`/`technique_ids`/`tactic_ids` passthrough. Frontend does NOT yet expose a free-form JSON `payload` editor (intentionally keeping submission bounded to typed fields: `title`, `summary`, `target_agents`, `task_type`, `alert_id`, `incident_id`, `evidence_refs`, optional `timeout_seconds`/`idempotency_key`) until the structured `payload` sub-schema is formally frozen by DJ + Pranjal.
5. **Dual Role Check (`GET /api/v1/agents` vs `POST /api/v1/investigations`):** `GET` allows `READ_ACCESS_ROLES` (incl. `read_only`); `POST` allows `ANALYST_OR_HIGHER_ROLES` (`read_only`/`service`/`agent` → `403`). Frontend keeps the Submit button disabled for `read_only` AND handles backend `HTTP 403` fail-closed.

---

## 3. HTTP Error Matrix Expected by Frontend

| HTTP Status | Meaning | Frontend Classification | Retryable? | Clears Session? | UI Behavior |
|---:|---|---|---:|---:|---|
| `200` | Valid `completed`, `insufficient_evidence`, or `partial_failure` | Success / Partial Failure | N/A | No | Renders exact lifecycle & flat specialist cards; never hides failed/missing specialists |
| `202` *(provisional)* | Future async queued acceptance (`pending`/`running`) | In Progress (`accepted_async`) | Manual status refresh only | No | Never displayed as `completed` |
| `207` *(rejected alt)* | Multi-Status (not recommended by DJ proposal) | Malformed / Unsupported | No | No | Rejected fail-closed until explicitly standardized |
| `401` | Unauthenticated or expired/invalidated JWT | `authentication_required` / `session_expired` | No | Yes | Redirects/links to `/login` (`reason=session_expired` on expiry); zero Retry |
| `403` | Insufficient RBAC role or missing tenant boundary | `authorization_denied` | No | **No** | `Access Denied (HTTP 403)`; zero Retry, zero Sign-In link |
| `404` (unmounted) | Phase 5 route not mounted on backend | `supported: false` | No | No | Honest `Endpoint Pending (HTTP 404)` notice; submit disabled; zero fabricated data |
| `404` (detail) | Investigation missing or belongs to another tenant | `investigation_not_found` | No | No | Safe non-leaking not-found error; zero cross-tenant info |
| `422` | Invalid payload, duplicate target, bad evidence ref, prohibited action, or timeout `<= 0.1` | `validation_rejected` | No | No | Displays scrubbed field-level validation issues only; zero stack traces/secrets |
| `429` | Rate limit exceeded (`Retry-After` header) | `rate_limited` | Manual only (after wait) | No | Displays `Rate Limit Exceeded (HTTP 429)`, wait hint in seconds, and `Correlation ID` |
| `503` | All specialists/broker unavailable | `unavailable` | Manual only | No | Honest `HTTP 503` unavailable banner with scrubbed text & `Correlation ID` |
| `504` | Entire investigation execution timed out | `timeout` | Manual only | No | Honest `HTTP 504` timeout banner with scrubbed text & `Correlation ID` |

---

## 4. Provisional Fields Pending Formal Freeze

- `POST /api/v1/investigations` async `202` queue contract and `payload` sub-schema.
- `GET /api/v1/agents` route path and `correlation_id` / `diagnostic_code` body fields (versus header-only).
- `GET /api/v1/investigations` pagination envelope (`items`, `total`, `limit`, `offset`, `has_more`, `error`).
- `MultiAgentInvestigationRecord.request_id`, `correlation_id`, `attempts`, `deduplicated`.
- `MultiAgentInvestigationTaskSubmission.idempotency_key`.
- Explicit `tenant_id` requirement for `admin` on `/api/v1/investigations*`.
- Project Owner authorization for `AGENTS_ROUTES_ENABLED` (currently `False` default and NOT mounted in `backend/main.py`).
