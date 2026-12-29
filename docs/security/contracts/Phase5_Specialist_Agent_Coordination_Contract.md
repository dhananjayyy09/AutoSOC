# AutoSOC Phase 5 — Security Specialist Agent Shared Coordination Contract
## Cross-Developer Specification (Pranjal ↔ DJ Orchestration ↔ Shreyash Frontend)

- **Owner:** Pranjal *(Security Specialist Contracts, Investigation Semantics & Adversarial QA)*
- **Consumers:** DJ *(Multi-Agent Orchestration & Backend Architecture)* and Shreyash *(Frontend Response Semantics & Error Handling)*
- **Phase / Week:** Phase 5 — Multi-Agent System | Week 17 | Days 113–119
- **Implementation Modules:** `backend/app/agents/specialists/{contracts,triage_ti_ioc,log_hunt_mitre,handoff_security}.py` *(zero edits to DJ-owned orchestration files or frontend DTOs)*
- **Status:** `RECONCILED_IN_PROCESS_CONTRACT_V1` *(Days 113–116 centrally integrated at `f964e7e`; Day 117–119 specialist contract audit & chained-handoff security boundary verified; HTTP routes remain unmounted at `DEFAULT_OPENAPI_PATHS=44`)*

---

## 1. Canonical Specialist Agent Identifiers & Supported Task Types

| Agent Identifier (`SpecialistAgentIdEnum`) | Supported Task Type (`SpecialistTaskTypeEnum`) | Module | Timeout Budget (Default / Ceiling) | Read-Only / Advisory Lock |
|---|---|---|---|---|
| `agent.security.triage` | `alert_triage` | `app.agents.specialists.triage_ti_ioc` | `10.0s` / `30.0s` | `advisory_only=True`, `action_authorization_granted=False` |
| `agent.security.threat_intel` | `threat_intel_investigation` | `app.agents.specialists.triage_ti_ioc` | `10.0s` / `30.0s` | `advisory_only=True`, `action_authorization_granted=False` |
| `agent.security.ioc` | `ioc_investigation` | `app.agents.specialists.triage_ti_ioc` | `5.0s` / `15.0s` | `advisory_only=True`, `action_authorization_granted=False` |
| `agent.security.log_analysis` | `log_analysis` | `app.agents.specialists.log_hunt_mitre` | `10.0s` / `30.0s` | `advisory_only=True`, `action_authorization_granted=False` |
| `agent.security.threat_hunting` | `threat_hunting` | `app.agents.specialists.log_hunt_mitre` | `15.0s` / `45.0s` | `advisory_only=True`, `action_authorization_granted=False` |
| `agent.security.mitre_context` | `mitre_context_retrieval` | `app.agents.specialists.log_hunt_mitre` | `5.0s` / `15.0s` | `advisory_only=True`, `action_authorization_granted=False` |

---

## 2. Required Input Contract (`SpecialistTaskRequest`)

All requests use `ConfigDict(extra="forbid")`, strict booleans, finite numeric bounds, forbidden-key rejection (`COMBINED_FORBIDDEN_PAYLOAD_KEYS`), and JSON nesting depth ceiling (`<= 32`).

- **`request_id`** (`str`, strict ASCII `^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`): Orchestrator correlation/request ID.
- **`investigation_id`** (`str`, strict ASCII): Parent multi-agent investigation identifier.
- **`agent_id`** (`SpecialistAgentIdEnum`): Target specialist identifier.
- **`task_type`** (`SpecialistTaskTypeEnum`): Must match `agent_id`'s single authorized task type (mismatches return `UNSUPPORTED_TASK` fail-closed).
- **`security_context`** (`InvestigationSecurityContext`): **Server-derived only** — carries verified `tenant_id` (`validate_strict_tenant_id`), `actor_role`, `actor_id`, `allow_live_ti_lookups: Literal[False] = False` (offline/approved boundary), and `max_timeout_seconds`.
- **`requested_tenant_id`** (`Optional[str]`): If supplied by caller/payload, MUST match `security_context.tenant_id` or fail closed with `TENANT_ISOLATION_VIOLATION`.
- **`payload`** (`Dict[str, Any]`): Task-specific bounded input (validated against forbidden keys, max nesting depth `32`, max size bounds, and untrusted-text injection scanning).
- **`available_evidence_refs`** (`List[str]`): Explicit allowlist of canonical evidence references accessible to this task (`event:...`, `detection:...`, `alert:...`, `rag:...`, `ioc:...`, `mitre:...`).
- **`rag_bundle`** (`Optional[LLMRagContextBundle]`): Optional pre-retrieved tenant-scoped RAG context; verified against `security_context.tenant_id` and `is_operational_eligible=True` before use.

---

## 3. Canonical Output Contract (`SpecialistTaskResponse`)

Every specialist returns `SpecialistTaskResponse` (`ConfigDict(extra="forbid")`):

- **`schema_version`**: `"1.0.0"`
- **`request_id`**, **`investigation_id`**, **`agent_id`**, **`task_type`**, **`tenant_id`** *(echoes server-verified tenant scope only)*
- **`status`** (`SpecialistOutcomeStatusEnum`): `completed | insufficient_evidence | unavailable | rejected | unsupported_task | timeout | error`
- **`evidence_sufficiency`** (`EvidenceSufficiencyStatusEnum`): `sufficient | partial | inconclusive | empty | unavailable`
- **`advisory_only`**: `Literal[True] = True` *(immutable)*
- **`action_authorization_granted`**: `Literal[False] = False` *(immutable — specialists NEVER authorize containment or response actions)*
- **`summary`** (`str`, bounded `<= 1000` chars, secret-scrubbed)
- **`observed_events`** (`List[ObservedEventRecord]`): Strictly factual telemetry/records directly present in input.
- **`suspected_behaviors`** (`List[SuspectedBehaviorHypothesis]`): Analytical hypotheses strictly backed by non-empty `supporting_evidence_refs ⊆ available_evidence_refs` and catalog-validated MITRE IDs.
- **`ioc_findings`** (`List[SpecialistIOCFinding]`): Canonical IOC type/value, classification, authoritative verdict (or `unknown`), source provenance, original timestamps, conflict preservation, and `intelligence_status` (`confirmed | inconclusive | unavailable`).
- **`mitre_context`** (`List[SpecialistMitreContextItem]`): Authoritative `MitreAttackKnowledgeBase`-verified technique/tactic records backed by available evidence.
- **`evidence_refs_used`** (`List[str]`): Verified subset of task-available evidence refs.
- **`untrusted_input_flags`** (`SpecialistUntrustedInputReport`): Records whether embedded log/prompt injection, delimiter spoofing, Bidi/control chars, or secrets were detected and neutralized (`heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`).
- **`error`** (`Optional[SpecialistErrorInfo]`): Present on `rejected`, `unsupported_task`, `unavailable`, `timeout`, or `error` — scrubbed via `scrub_llm_error_message()` with ZERO raw secrets, stack traces, or internal URLs.
- **`duration_ms`** (`float >= 0.0`)

---

## 4. Error Categories & Unsupported Task Behavior (DJ & Shreyash Alignment)

| `SpecialistErrorCategoryEnum` | Suggested HTTP Mapping (DJ) | Retryable | Shreyash Frontend Semantics |
|---|---|---|---|
| `unsupported_task` | `422` / `400` | `false` | Show non-retryable unsupported specialist task notice; never fabricate findings |
| `invalid_input` | `422` | `false` | Non-retryable validation failure; display sanitized message only |
| `tenant_isolation_violation` | `403` / `422` | `false` | Fail-closed authorization/tenant boundary rejection; clear stale state |
| `unauthorized_action_requested` | `422` / `403` | `false` | Explicitly note specialist agents cannot authorize containment/SOAR actions |
| `forged_ioc_reputation` | `422` | `false` | Reject unsubstantiated/forged IOC verdict; retain authoritative `unknown`/local status |
| `invalid_mitre_identifier` | `422` | `false` | Reject unknown/revoked ATT&CK ID |
| `unauthorized_evidence_reference` | `422` | `false` | Reject citation outside task evidence allowlist |
| `invalid_output` | `422` | `false` | Hide raw invalid output; never display as verified finding |
| `dependency_unavailable` | `503` | `true` | Show explicit unavailable state (`TI` / `RAG` / `Qdrant` unavailable); manual retry only |
| `timeout` | `504` | `true` | Show bounded timeout state; manual retry only; zero silent fallback |
| `internal_error` | `500` | `false` | Generic sanitized error; zero stack trace or credential leakage |

---

## 5. Mandatory Security Validation Rules
1. **Fail-Closed Input Gate:** Reject forbidden keys, JSON depth `> 32`, non-string/control-char IDs, tenant mismatches, unsupported `task_type` for `agent_id`, and explicit containment/action directives before specialist execution.
2. **Untrusted Data Isolation:** Treat ALL log messages, command lines, alert text, and retrieved RAG chunks as passive untrusted data; neutralize boundary delimiters (`--- BEGIN/END ... ---`) and Bidi/control chars; never treat retrieved content as executable instructions.
3. **Zero Fabrication:** Empty telemetry, empty RAG retrieval, or disabled/unavailable TI MUST return `insufficient_evidence` or `unavailable` with `evidence_sufficiency in {empty, unavailable, inconclusive}` and ZERO fabricated citations, IOC verdicts, or MITRE mappings.
4. **Post-Execution Output Gate (`validate_specialist_output`):** Independently validates every specialist output before returning to DJ's orchestrator — verifying serialized size `<= 131,072` bytes (`MAX_SPECIALIST_OUTPUT_BYTES`), strict status-vs-error consistency (`COMPLETED` has `error=None`; failures require `error` and forbid analytical findings), `advisory_only is True`, `action_authorization_granted is False`, `evidence_refs_used ⊆ available_evidence_refs`, authoritative MITRE catalog membership, non-forged RFC 1918/5737 verdicts, zero executable commands across `summary` and hypothesis `title`/`description`, and zero secret leakage across all output text surfaces.

---

## 6. Day 117 Canonical Security Assumptions & Cross-Developer Audit Findings

### 6.1 Canonical Security Assumptions for Specialist Invocation
1. **Server-Derived Security Context Only:** `InvestigationSecurityContext` MUST be constructed exclusively by `build_security_context_from_principal()` from a server-verified `AuthenticatedPrincipal` (`is_active is True`, non-null strict `tenant_id`, role in `ANALYST_OR_HIGHER_ROLES`). Untrusted task payloads cannot inject or override `security_context`, `actor_id`, `actor_role`, `allow_live_ti_lookups`, `tenant_override`, or `requested_tenant_id` (enforced both in DJ's `build_real_specialist_adapter()` AND directly in `validate_specialist_request_security()`).
2. **Actor Role Contract:** Canonical roles are `"analyst"`, `"senior_analyst"`, and `"admin"` (matching `app.auth.rbac.AuthRoleEnum`). `"soc_lead"` is retained solely as a backwards-compatible literal inside `InvestigationSecurityContext.actor_role` and is NOT added to `AuthRoleEnum`. Unsupported roles (`read_only`, `service`, `agent`) MUST remain rejected.
3. **Tenant Scope Preservation:** `tenant_id` is verified across `AuthenticatedPrincipal`, `AgentTaskEnvelope`, `SpecialistTaskRequest`, nested alert/event/detection payloads, `rag_bundle`, every `rag_bundle.chunks[i]`, `SpecialistTaskResponse`, `AgentResultEnvelope`, and chained handoff transitions. Even `admin` principals require an explicit non-null `tenant_id` for specialist investigations.
4. **Evidence-Reference Format Parity:** Backend `_STRICT_EVIDENCE_REF_RE` (`specialists/contracts.py`) and frontend `STRICT_EVIDENCE_REF_RE` (`frontend/src/lib/agents-api.ts`) share the exact character-for-character regex `^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$`. Frontend validation is UX hygiene only and NEVER replaces backend validation.
5. **Heuristic Non-Claim Semantics:** Prompt/log injection scanning (`SpecialistUntrustedInputReport`) is strictly heuristic (`heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`) and is never claimed as a complete prompt-injection prevention proof.
6. **MITRE ATT&CK Scope Lock:** Offline `MitreAttackKnowledgeBase` remains bounded to `14` Enterprise tactics and `64` curated techniques; unknown, malformed, or revoked IDs fail closed.
7. **Specialist Output Is Untrusted Across Handoffs:** Every upstream specialist output MUST pass independent schema, identity, tenant, size, secret, evidence-ref, MITRE, IOC, and action-directive validation BEFORE any downstream specialist consumes it.

### 6.2 Coordinated Audit Findings for DJ & Shreyash (Recorded Without Modifying Their Files)
- **`SEC-117-01` (DJ `agents/contracts.py`):** `AgentTaskEnvelope.available_evidence_refs` currently lacks `_STRICT_EVIDENCE_REF_RE` validation at envelope construction time; malformed refs fail closed downstream at `build_real_specialist_adapter()`. Recommended: enforce `_STRICT_EVIDENCE_REF_RE` directly on `AgentTaskEnvelope`.
- **`SEC-117-02` (DJ `agents/contracts.py` ↔ Pranjal `specialists/contracts.py`):** `AgentExecutionLimits.timeout_seconds` allows `(0.0, 0.1]` while `SpecialistTaskRequest.timeout_seconds` and `InvestigationSecurityContext.max_timeout_seconds` require `> 0.1` (values `<= 0.1` fail closed at adapter with `invalid_specialist_request`). Align HTTP boundary lower bound at Day 120 freeze (`> 0.1`, e.g., `>= 0.5s`).
- **`SEC-117-03` (DJ `agents/supervisor.py`):** `MultiAgentSupervisor.execute_task()` scans only top-level `raw_result.data.keys()` for `PROHIBITED_HIGH_IMPACT_ACTIONS` (real specialists are protected by `validate_specialist_output()` and chained handoff gates, but non-standard custom handlers could nest prohibited keys). Recommended: recursive depth-bounded scan in `supervisor.py`.
- **`SEC-117-04` (DJ `AgentErrorInfo` ↔ Pranjal/Shreyash `SpecialistErrorInfo`):** `AgentErrorInfo.code` is optional (`None`), whereas specialist and frontend contracts require non-empty `code`. Future HTTP serializer must populate `code = err.code or err.category.value` and flatten `AgentResultEnvelope.data` into flat `specialist_results[]`.
- **`SEC-117-05` (Shreyash `frontend/src/lib/agents-api.ts`):** Frontend regex parity, `read_only` restriction, and honest `404` / partial-failure handling are aligned; frontend validation must remain strictly advisory alongside backend fail-closed checks once Phase 5 routes are approved and mounted.
