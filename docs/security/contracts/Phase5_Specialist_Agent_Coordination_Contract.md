# AutoSOC Phase 5 — Security Specialist Agent Shared Coordination Contract
## Cross-Developer Specification (Pranjal ↔ DJ Orchestration ↔ Shreyash Frontend)

- **Owner:** Pranjal *(Security Specialist Contracts, Investigation Semantics & Adversarial QA)*
- **Consumers:** DJ *(Multi-Agent Orchestration & Backend Architecture)* and Shreyash *(Frontend Response Semantics & Error Handling)*
- **Phase / Week:** Phase 5 — Multi-Agent System | Week 17 | Days 113–116
- **Implementation Module:** `backend/app/agents/specialists/contracts.py` *(zero edits to `backend/app/agents/__init__.py` or DJ-owned orchestrator modules)*
- **Status:** `PROPOSED_SHARED_CONTRACT_V1` *(ready for DJ orchestrator dispatch without altering existing Phase 1–4 API routes)*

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
4. **Post-Execution Output Gate (`validate_specialist_output`):** Independently validates every specialist output before returning to DJ's orchestrator — verifying `advisory_only is True`, `action_authorization_granted is False`, `evidence_refs_used ⊆ available_evidence_refs`, authoritative MITRE catalog membership, non-forged RFC 1918/5737 verdicts, zero executable commands, and zero secret leakage.
