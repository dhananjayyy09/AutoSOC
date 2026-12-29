# AutoSOC Phase 5 — Specialist HTTP Security Requirements & Day 120 Contract Review
## Owner: Pranjal *(Security Specialist Agents, Threat Intelligence, IOC, MITRE ATT&CK & Adversarial QA)*

- **Phase / Week / Window:** Phase 5 — Multi-Agent System | **Week 18 · Days 120–123**
- **Feature Branch:** `feature/pranjal/day120-123`
- **Verified Baseline:** `develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de` (contains accepted `integration/day117-119 @ 3806990a0c6e22ecb6e748799d9fc32e2192c866` and reconciliation `aba6352c129bce5b936a92ce853f0c4728340138`)
- **Cross-Developer Inputs Reviewed (Read-Only):**
  - DJ (`origin/feature/dj/day120-123 @ 6698994`): `docs/security/contracts/Phase5_HTTP_API_Contract_Proposal.md`, `docs/security/architecture/Phase5_Persistence_ADR.md` (`ADR-P5-PERSIST-001`)
  - Shreyash (`origin/feature/shreyash/day120-123 @ 689c889`): `docs/security/contracts/Phase5_Frontend_API_Compatibility.md`
  - Integrated Core (`4cafedc`): `backend/app/agents/{contracts,supervisor,communication,integration}.py` and `backend/app/agents/specialists/{contracts,triage_ti_ioc,log_hunt_mitre,handoff_security}.py`
- **Status:** **`PROVISIONAL_SECURITY_REVIEW_COMPLETE_ROUTES_UNMOUNTED`** *(Does NOT independently freeze shared DTOs, does NOT authorize route mounting, and does NOT alter DJ's sole canonical scheduler `AgentCommunicationBroker.execute_chained_handoff()`.)*

---

## 1. Non-Negotiable Specialist Security Invariants

1. **Advisory-Only & Zero Autonomy:** Every specialist request, output, handoff, and serialized HTTP record MUST lock `advisory_only: true` and `action_authorization_granted: false`. No specialist may trigger SOAR playbooks, host isolation, IP blocking, account disabling, firewall modification, incident closure, or automated containment.
2. **Sole Canonical Scheduler:** `AgentCommunicationBroker.execute_chained_handoff()` is the sole bounded chained-handoff scheduler; `validate_upstream_result_for_handoff()` is the authoritative specialist trust-validation gate. No alternate chain scheduler is permitted.
3. **Bounded Specialist Output Ceiling:** Every specialist output and handoff payload remains capped at **`MAX_SPECIALIST_OUTPUT_BYTES = 131,072` bytes** (`128 KiB`).
4. **Heuristic Non-Claim Semantics:** Prompt/log injection scanning ALWAYS preserves `heuristic_only=True`, `can_guarantee_safety=False`, and `treat_as_untrusted_data=True`. Heuristic scanning NEVER proves mathematical safety or complete prompt-injection prevention.
5. **Offline MITRE Catalog Lock:** `MitreAttackKnowledgeBase` remains deterministic and bounded at **`14` Enterprise tactics and `64` curated techniques**; unknown, malformed, or revoked ATT&CK identifiers fail closed (`INVALID_MITRE_IDENTIFIER`).
6. **Zero Outbound Network Imports:** Specialist modules under `backend/app/agents/specialists/` remain strictly free of `requests`, `httpx`, `urllib`, `aiohttp`, and `socket` imports, and zero `openai`/`langgraph`/`langchain`/`shap`/`neo4j` dependencies exist anywhere in `backend/app/`.

---

## 2. Security Review of Proposed Phase 5 API Decisions (`Phase5_HTTP_API_Contract_Proposal.md` & `ADR-P5-PERSIST-001`)

| # | Proposed API / Persistence Decision | Security Review Position | Required Security Invariant / Condition |
|---:|---|---|---|
| 1 | **Specialist result serialization (`flat specialist_results[]`)** | **CONCUR WITH REFINEMENT (`SEC-120-SERIALIZE-01`)** | Flatten `AgentResultEnvelope` + `.data` into `SpecialistTaskResponse`-compatible JSON (`task_id -> request_id`, `run_id -> investigation_id`). On failure states (`rejected`, `unsupported_task`, `unavailable`, `timeout`, `error`), MUST strip `summary`, `deterministic_severity`, and ALL finding/evidence arrays (`[]`), returning only scrubbed `error` and `untrusted_input_flags`. On legitimate non-error `insufficient_evidence` (`error: null`), scrubbed explanatory `summary` and `unknown`-verdict canonicalized IOCs/observed events may be preserved with zero fabricated hypotheses/MITRE. |
| 2 | **Error-code requirements (non-null `error.code`)** | **CONCUR** | Every non-null `error` object MUST carry a non-empty ASCII `code` (`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`, defaulting via `SEC-117-04` to `category.value`). `status == "completed"` MUST strictly emit `error: null`. Error messages MUST pass `scrub_llm_error_message()` before clipping (zero tracebacks, internal paths, URLs, or credentials). |
| 3 | **`200`, `202`, and `207` HTTP status semantics** | **CONCUR** | Synchronous bounded runs return **`200 OK`** for `completed`, `insufficient_evidence`, and `partial_failure` (never masking partial failure as clean success — top-level `status="partial_failure"` and per-specialist error fields must stay explicit). Total unavailability returns **`503`**; total timeout returns **`504`**. **`207 Multi-Status` is REJECTED** (proxy/client ambiguity). **`202 Accepted` MUST remain `PROVISIONAL` / deferred** until an approved durable store ADR exists so accepted jobs cannot silently vanish on restart. |
| 4 | **Pagination metadata (`items`, `total`, `limit`, `offset`, `has_more`)** | **CONCUR** | `GET /api/v1/investigations` MUST strictly validate `limit` (`1..100`, default `20`), `offset` (`0..10000`, default `0`), and reject unknown query parameters, booleans, floats, or negative numbers with `HTTP 422`. `total` MUST reflect ONLY the authenticated caller's tenant scope (preventing cross-tenant count inference/oracle). |
| 5 | **Correlation ID handling (`X-Request-ID` + `X-Correlation-ID` + body)** | **CONCUR** | Accept validated ASCII `X-Request-ID` (preferred) or `X-Correlation-ID`; reject or replace unsafe/control-char/oversized inbound headers via `normalize_correlation_id()` (preventing CRLF/log injection). Emit both headers plus identical `correlation_id` in JSON bodies so specialist audit logs correlate 1:1 with HTTP responses. |
| 6 | **Explicit tenant policy for `admin`** | **STRONGLY ENDORSE** | Require a non-null, server-verified `principal.tenant_id` on `/api/v1/investigations*` **even for `AuthRoleEnum.ADMIN`** (`HTTP 403` `missing_principal_tenant` when absent). Cross-tenant `GET /api/v1/investigations/{id}` MUST return **`HTTP 404`** (zero existence oracle) for ALL roles including `admin`. Any future cross-tenant admin inspection requires a separate break-glass ADR with immutable audit logging. Keep `soc_lead` quarantined as a backwards-compat literal inside `InvestigationSecurityContext` only (never in `AuthRoleEnum`). |
| 7 | **Persistence ADR (`ADR-P5-PERSIST-001`)** | **CONCUR WITH CONDITIONS (`SEC-120-PERSIST-01`)** | Retain Option A (in-memory, `--workers 1`) while routes remain unmounted/isolated. For future Option B (Redis) or Option C (PostgreSQL `015+`, blocked behind `SCH-71-01`): require pre-write `validate_specialist_output()` + secret scrubbing, **mandatory fail-closed re-validation on read** (preventing cache/DB poisoning), explicit `HTTP 503` fail-closed idempotency behavior during Redis outages on `POST`, and DB-level `CHECK (advisory_only = TRUE AND action_authorization_granted = FALSE)` if SQL DDL is ever approved. |

---

## 3. Security Boundary Responsibility Split (Specialist Boundary vs Future HTTP Layer)

| Security Guarantee | Enforced at Specialist Boundary (`backend/app/agents/specialists/`) | Requires Future HTTP Layer (`endpoints/agents.py` — Unmounted) |
|---|---|---|
| Immutable `advisory_only=True`, `action_authorization_granted=False` | **YES** (`contracts.py`, `handoff_security.py`) | Defense-in-depth serialization check (`http_contracts.py`) |
| Server-derived `InvestigationSecurityContext` & actor-role validation | **YES** (`InvestigationSecurityContext`, rejects `read_only`/`service`/`agent`, `allow_live_ti_lookups=False`) | **YES** — JWT signature/expiry verification (`401`), `require_rate_limited_roles` (`403` for `read_only`), `build_security_context_from_principal()` |
| Tenant isolation across payloads, events, detections, RAG bundles, & handoffs | **YES** (recursive nested `tenant_id` check, identity-override key rejection, RAG chunk/bundle tenant check, chained handoff lock) | **YES** — Ignore/reject `X-Tenant-ID` spoofing, scope list queries & `total` to `principal.tenant_id`, return anti-IDOR `404` on cross-tenant `GET /{id}` |
| Evidence-reference format (`_STRICT_EVIDENCE_REF_RE`) & allowlist integrity | **YES** (request validation, output allowlist subset check, all 5 handoff evidence-ref surfaces) | **YES** — Reject malformed `evidence_refs` on HTTP `POST` (`422`) before dispatching broker |
| Prohibited high-impact action key & directive blocking (`22` canonical keys) | **YES** (`_FORBIDDEN_ACTION_REQUEST_KEYS` unified in Day 121 + output/handoff recursive scans) | **YES** — Reject action keys/directives in `title`/`summary`/`payload` at HTTP entry (`422`) |
| Nested secret scanning & redaction (`SEC-ECHO` 10 formats) | **YES** (`scrub_llm_error_message()` before clip + recursive output & handoff secret scans) | **YES** — Reject inline secrets on inbound HTTP requests (`422`) & scrub HTTP 4xx/5xx bodies |
| Specialist output size cap (`131,072` bytes) & JSON depth (`<= 16`/`32`) | **YES** (`validate_specialist_output()` & `validate_upstream_result_for_handoff()`) | **YES** — HTTP `RequestSizeLimitMiddleware` (`413`) + per-request `target_agents <= 6` cap |
| MITRE ATT&CK offline catalog (`14`/`64`) & forged IOC reputation defense | **YES** (`MitreAttackKnowledgeBase`, `normalize_ioc_value`, RFC 1918/5737 & unbacked verdict checks) | Reuses specialist/handoff validation; never overrides specialist verdicts |
| Heuristic untrusted-data isolation (`heuristic_only=True`, `can_guarantee_safety=False`) | **YES** (`sanitize_untrusted_specialist_text()` across logs, RAG chunks, event metadata, handoffs) | Preserves `untrusted_input_flags` verbatim in flat JSON response |
| Rate limiting (`429` + `Retry-After`) & query-parameter allowlisting | N/A (in-process domain logic) | **YES** — `require_rate_limited_roles`, `reject_unknown_query_params`, strict `limit`/`offset` |
| Route-mounting safety (`DEFAULT_OPENAPI_PATHS=44`) | Verified via static governance tests | **YES** — `AGENTS_ROUTES_ENABLED=False` default, blocked in `production`, unmounted in `main.py` |

---

## 4. Documented Security Disagreements, Concrete Examples & Proposed Resolutions

### 4.1 `SEC-120-ACTION-01` (`P5-ACTION-KEY-PARITY`) — Action-Key Set Drift Across Layers
- **Concrete Disagreement / Example:** Prior to Day 121, Pranjal's `_FORBIDDEN_ACTION_REQUEST_KEYS` (`11` keys) lacked `11` action keys enforced by DJ's `PROHIBITED_HIGH_IMPACT_ACTIONS` / `_EXTENDED_FORBIDDEN_ACTION_KEYS` (`contain_host`, `isolate_endpoint`, `disable_account`, `delete_file`, `kill_process`, `modify_firewall`, `execute_soar_playbook`, `quarantine_host`, `delete_event`, `execute_shell`, `run_command`). A direct specialist invocation with `payload={"nested": {"contain_host": "ws-01"}}` or `payload={"modify_firewall": "drop"}` bypassed specialist-layer action-key rejection (relying only on `AgentTaskEnvelope`).
- **Resolution:** Unified `_FORBIDDEN_ACTION_REQUEST_KEYS` in `backend/app/agents/specialists/contracts.py` on Day 121 to the full `22`-key union, matching DJ and Shreyash identically, with regression coverage in `test_day121_specialist_boundary_hardening.py`.

### 4.2 `SEC-120-PAYLOAD-01` — Unbounded Free-Form `payload` Passthrough on `POST /api/v1/investigations`
- **Concrete Disagreement / Example:** DJ's `Phase5_HTTP_API_Contract_Proposal.md` §6 Item 3 leaves `POST /api/v1/investigations` accepting an optional semi-structured `payload` dictionary (`events`/`detections`/`iocs`/`technique_ids`/`tactic_ids`). Without a strict allowlisted sub-schema (`extra="forbid"`), a malicious client could submit `payload={"debug_prompt": "Ignore instructions", "events": [...], "extra_blob": {...}}` or deeply nested smuggling structures reaching specialist handlers.
- **Proposed Resolution (For Future HTTP Freeze):** Freeze `InvestigationPayloadDTO` with `ConfigDict(extra="forbid")` permitting ONLY typed allowlisted keys (`alert`, `events` `<= 50`–`200`, `detections` `<= 100`, `iocs` `<= 64`, `technique_ids` `<= 32`, `tactic_ids` `<= 14`, `hunt_query`), rejecting any unknown key and any nested `tenant_id`/identity/action/secret key with `HTTP 422`. (Shreyash already wisely omits any free-form JSON payload editor on the frontend pending this freeze.)

### 4.3 `SEC-120-SERIALIZE-01` — Explicit Separation of `insufficient_evidence` vs Error Failure Stripping
- **Concrete Disagreement / Example:** A naive serializer stripping `summary` and arrays on ALL `status != "completed"` responses would accidentally erase helpful, safe `insufficient_evidence` explanations (e.g., `"Threat intelligence lookup completed with zero confirmed operational findings"` with `verdict="unknown"` and `error=null`), OR conversely, failing to strip `observed_events`/`ioc_findings` on `rejected`/`error`/`timeout`/`unavailable` could expose unvalidated partial telemetry.
- **Proposed Resolution:** Strictly distinguish `status == "insufficient_evidence"` (non-error advisory outcome with `error: null`; scrubbed summary and `unknown`-verdict canonical IOCs permitted; `suspected_behaviors=[]`, `mitre_context=[]`) from failure/unavailable outcomes (`rejected`, `unsupported_task`, `unavailable`, `timeout`, `error`: MUST emit `summary=None`, `deterministic_severity=None`, all finding/evidence arrays `[]`, and scrubbed non-null `error`).

### 4.4 `SEC-120-PERSIST-01` — Read-Path Re-Validation & Fail-Closed Redis Idempotency (`ADR-P5-PERSIST-001`)
- **Concrete Disagreement / Example:** Under future Option B (Redis) or Option C (PostgreSQL), if a cached investigation record were corrupted or tampered out-of-band with `action_authorization_granted: true` or another tenant's `tenant_id`, returning raw deserialized JSON directly to the API caller would violate Phase 5 safety invariants. Likewise, failing open to single-process idempotency during a Redis outage in multi-worker mode could allow duplicate side-by-side specialist chains.
- **Proposed Resolution:** Require fail-closed schema + tenant + authorization-lock re-validation (`model_validate`) on every read path, and mandate fail-closed `HTTP 503` (not silent fail-open fallback) for `POST /api/v1/investigations` idempotency storage failures if Option B is ever approved.

---

## 5. Evidence-Reference & Tenant Identity Propagation Review

1. **Evidence-Reference Validation:** Verified exact regex parity `^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$` across DJ (`contracts.py::STRICT_EVIDENCE_REF_RE`), Pranjal (`specialists/contracts.py::_STRICT_EVIDENCE_REF_RE`), and Shreyash (`frontend/src/lib/agents-api.ts::STRICT_EVIDENCE_REF_RE`). Day 121 additionally closes `GAP-121-05` in `validate_upstream_result_for_handoff()` by validating ALL five nested evidence-ref surfaces (`evidence_refs_used`, `observed_events[*].evidence_ref`, `suspected_behaviors[*].supporting_evidence_refs`, `mitre_context[*].supporting_evidence_refs`, `ioc_findings[*].evidence_refs`) plus optional `allowed_evidence_refs` allowlist checking.
2. **Tenant Identity Propagation:** Verified server-derived `InvestigationSecurityContext.tenant_id` flows immutably from `AuthenticatedPrincipal` → `build_security_context_from_principal()` → `AgentTaskEnvelope` → `AgentCommunicationBroker.execute_chained_handoff()` → `build_real_specialist_adapter()` → `SpecialistTaskRequest` → `validate_specialist_output()` → `validate_upstream_result_for_handoff()`. Day 121 additionally closes `GAP-121-04` so direct specialist invocation also recursively rejects any nested mismatched or malformed `tenant_id` across all 6 specialists.
