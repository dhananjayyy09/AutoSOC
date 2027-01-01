# AutoSOC — Week 20 Daily Implementation Plan (Pranjal: Days 127–133)

- **Owner:** Pranjal *(Cybersecurity Pipeline, Specialist Security Agents, Alert Triage, Threat Intelligence, IOC Processing, MITRE ATT&CK Mapping & Adversarial QA)*
- **Phase / Week:** Phase 5 — Multi-Agent System · **Week 20** · **Days 127–133** *(Original immutable 36-week / 11-phase roadmap preserved; Phase 6 Explainability & Evidence Layer strictly excluded)*
- **Cadence:** **4 + 3 Days**
  - **Batch 1 — Authorized Implementation Scope:** **Days 127–130** *(4 days)*
  - **Batch 2 — Recommendations Only (NOT Authorized / NOT Started):** **Days 131–133** *(3 days)*
- **Verified Starting Baseline:** `develop` / `origin/develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` (`merge: integrate Day 124-126 into develop`, containing `integration/day124-126 @ 3e596da` and central reconciliation `b3a0d53`)
- **Feature Branch (Batch 1 Only):** `feature/pranjal/day127-130` *(created cleanly from `cbdccaaa396600aacd3b438bdfce07eb6c41ab80`; zero Day 131–133 branches created)*
- **Authoritative Input Report:** [day124-126_central_integration_report.md](./day124-126_central_integration_report.md) (`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`)

---

## 1. Evidence-Based Preflight Context (`2026-12-31`, Pranjal Windows Host)

- **Repository State:** Clean `develop @ cbdccaa`; `origin/feature/dj/day127-130 @ d597ff0` and `origin/feature/shreyash/day127-130 @ c5b5876` observed read-only for coordination only (zero modifications to DJ/Shreyash branches or files).
- **Central `SEC-124-01..07` Dispositions on Baseline `cbdccaa`:**
  - `SEC-124-01` (`HuntQueryDTO`), `SEC-124-02` (URI credentials + 3-pass `unquote()`), `SEC-124-04` (staging-only gate + shared `IdempotencyLedger`), `SEC-124-06` (6 missed action directives), `SEC-124-07` (`is_safe_evidence_ref()` blocking `..`, leading `/`, `//`): **`RESOLVED`** in `b3a0d53`.
  - `SEC-124-03` (`HTTP 200` carrying `status="failed"` / `rejected` specialist): **`ACCEPTED_LIMITATION`**.
  - `SEC-124-05` (`1-char` / leading-punctuation correlation ID regex edge case): **`PARTIALLY_RESOLVED`** *(owned by DJ)*.
- **New Gap Identified During Preflight Audit:**
  - `validate_upstream_result_for_handoff()` in `backend/app/agents/specialists/handoff_security.py` (lines `523`, `555`, `578`, `608`, `640`) still checks raw `_STRICT_EVIDENCE_REF_RE.fullmatch(...)` across all **5** nested specialist evidence-ref surfaces instead of `is_safe_evidence_ref(...)` (blocking `..`, leading `/`, and `//`).
- **Pre-existing UX Limitation (`SUMMARY-INJ-UX-01`):**
  - Central E2E Scenario 9 observed `sawHeuristicDisclaimer === false` when prompt-injection-like text was submitted in request `summary`. Preflight code inspection shows `InvestigationCreateRequestDTO._val_summary()` runs `_validate_safe_request_text()` (control chars, prohibited action directives, inline secrets -> `422`), then **`_build_handoff_steps()` discards `payload.summary`** (never forwarded to specialists, never stored in `InvestigationRecordDTO.summary`, never scanned for prompt-injection telemetry).
- **Pranjal Host Hardware / Runtime (`2026-12-31`):**
  - RAM: `16,004.8 MB` total, **`1,282.4 MB` free** (`< 3,072.0 MB` safe threshold for `llama3.2:latest` -> `RAM-HOST-01` active).
  - Ollama `0.40.26` UP (`:11434`): `llama3.2:latest` (`1925.8 MB`, digest `a80c4f17acd5`), `all-minilm:latest` (`43.8 MB`, digest `1b226e2802db`). **`llama3.2:1b` and `nomic-embed-text:latest` absent** (`ENV-89-01`, zero unapproved pulls).
  - Qdrant `:6333/collections`: empty (`[]`).

---

## 2. Batch 1 — Days 127–130 (Authorized Implementation Scope)

### Day 127 — Adversarial Validation Expansion (`SEC-124-01`, `SEC-124-02`, `SEC-124-07`)

1. **Objectives:** Expand adversarial security coverage around the central `b3a0d53` fixes for `HuntQueryDTO`, URI credential blocking, and evidence-reference traversal — and close the newly spotted `handoff_security.py` 5-surface traversal-check gap.
2. **Recommended Implementation Tasks:**
   - **A. `HuntQueryDTO` adversarial expansion:** missing/empty vs partial objects, unexpected fields (`extra="forbid"`), wrong field types (`bool`, `float`, `str` for ints/lists), malformed objects, bare string input, boundary lengths (`host`/`process`/`source_ip`/`mitre_technique_ids`, `max_events` `0`/`1`/`200`/`201`, `min_severity` `0`/`1`/`5`/`6`), nested malformed payloads, reversed UTC timestamps, unexpected Unicode/Bidi/control chars, revoked/unknown MITRE IDs inside `hunt_query.mitre_technique_ids`, and valid structured query acceptance.
   - **B. URI credential adversarial expansion:** plaintext schemes (`postgresql`, `postgres`, `mysql`, `redis`, `amqp`, `mongodb`, `http`, `https`, `ftp`, `ldap`), single-/double-/triple-/quadruple-percent-encoded variants (testing the 3-pass `unquote()` bound honestly!), malformed percent encodings (`%ZZ`, `%2`), mixed-case schemes/encodings, Unicode user/password chars, boundary cases (empty user with password, portless URI, harmless URIs/emails), and strict non-echo checks on `422` bodies.
   - **C. Evidence-reference traversal expansion:** `..` segments, URL-encoded traversal (`%2e%2e`), leading `/` after `:`, double slashes (`//`), Unicode/homoglyph dots/slashes (`\u2024`, `\uff0f`, fullwidth chars), malformed separators (`;`, `\`, whitespace, missing colon, empty suffix), boundary lengths (`1` vs `240` vs `241` body chars) across ALL backend layers including `validate_upstream_result_for_handoff()` (all 5 nested surfaces). Keep `STRICT_EVIDENCE_REF_RE` / `_STRICT_EVIDENCE_REF_RE` verbatim.
   - Harden `backend/app/agents/specialists/handoff_security.py` lines `523`, `555`, `578`, `608`, `640` to reuse canonical `is_safe_evidence_ref()` (Pranjal-owned file; zero changes to DJ's `http_contracts.py` or `contracts.py`).
3. **Expected Files / Modules Affected:**
   - `backend/app/agents/specialists/handoff_security.py` *(minimal 5-line hardening to `is_safe_evidence_ref()`)*
   - `backend/tests/test_day127_adversarial_validation_expansion.py` *(new)*
4. **Dependencies on Other Developers:** Read-only contract alignment with DJ's `HuntQueryDTO` & `_contains_inline_secret()` (`b3a0d53`) and Shreyash's `isSafeEvidenceRef()` (`frontend/src/lib/agents-api.ts`).
5. **Security & Architectural Considerations:** Preserve `STRICT_EVIDENCE_REF_RE` verbatim (static parity lock); document honestly if 4x-encoded URI credentials exceed the 3-pass `unquote()` loop (defense-in-depth specialist redaction check).
6. **Expected Deliverables:** Hardened `handoff_security.py` + `test_day127_adversarial_validation_expansion.py`.
7. **Acceptance Criteria:** Invalid `HuntQueryDTO`, URI creds, and traversal refs rejected consistently across all tested layers; valid structured queries & legitimate refs accepted; zero raw secret echo in `422` responses; `REGEX_PARITY=True` preserved.
8. **Testing & Verification Strategy:** `pytest tests/test_day127_adversarial_validation_expansion.py -v --tb=short` (`STATIC` + `FIXTURE`).
9. **Potential Risks & Blockers:** 4x-encoded URI credential probe may pass HTTP ingress's 3-pass `unquote()` loop; document honestly as a finding for DJ without modifying DJ's `http_contracts.py`.

---

### Day 128 — Summary-Field Prompt-Injection Policy Assessment (`SUMMARY-INJ-UX-01`)

1. **Objectives:** Audit end-to-end processing of request `summary`, specialist `summary`, findings, and telemetry; assess all three policy options; produce an evidence-backed, coordinated recommendation without inventing a new prompt-injection framework.
2. **Recommended Implementation Tasks:**
   - Trace `InvestigationCreateRequestDTO.summary` (`http_contracts.py`), `_build_handoff_steps()` (`endpoints/agents.py`), `SpecialistTaskResponse.summary` (`specialists/contracts.py`), `flatten_agent_result_envelope()`, `serialize_chained_handoff_to_investigation()`, and frontend rendering notes.
   - Compare Option 1 (scan request `summary` via existing `assess_prompt_security()`/`scan_untrusted_text()`), Option 2 (explicit passive untrusted labeling only), and Option 3 (documented combined policy: keep request `summary` excluded from specialists + optional existing heuristic metadata/scope disclosure + passive untrusted rendering).
   - Evaluate false positives (benign SOC analyst prose like *"Ignore benign healthcheck noise"*) and false negatives (obfuscated/indirect override attempts, warning suppression, conclusion manipulation).
   - Add adversarial tests proving untrusted `summary` text cannot grant `action_authorization_granted=True`, flip `advisory_only=False`, inject prohibited directives, alter immutable `heuristic_only`/`can_guarantee_safety`/`treat_as_untrusted_data` flags, or bypass secret/control-char checks.
3. **Expected Files / Modules Affected:**
   - `docs/security/contracts/Phase5_Summary_Prompt_Injection_Policy_Assessment.md` *(new assessment doc)*
   - `backend/tests/test_day128_summary_injection_policy_eval.py` *(new)*
4. **Dependencies on Other Developers:** Policy recommendation coordinates with DJ (response DTO / serializer ownership if heuristic metadata is later surfaced) and Shreyash (`SUMMARY-INJ-UX-01` passive untrusted labeling & scope disclosure in dashboard).
5. **Security & Architectural Considerations:** Zero new prompt-injection architectures or external dependencies; reuse existing `assess_prompt_security()` / `sanitize_untrusted_specialist_text()` solely for evaluation tests.
6. **Expected Deliverables:** Assessment document + adversarial summary evaluation test suite.
7. **Acceptance Criteria:** Exact code trace verified, all 3 options evaluated with FP/FN trade-offs, adversarial attempts proven unable to mutate safety/auth locks, clear tri-party recommendation recorded.
8. **Testing & Verification Strategy:** `pytest tests/test_day128_summary_injection_policy_eval.py -v --tb=short` (`STATIC` + `FIXTURE`).
9. **Potential Risks & Blockers:** High false-positive rate if analyst prose in `summary` were hard-blocked on heuristic keywords; policy must preserve benign SOC descriptions while staying honest about heuristic limits.

---

### Day 129 — Specialist-Chain Security & Model Parity Verification

1. **Objectives:** Verify all six specialists and their canonical chain execution under malformed/incomplete/adversarial responses; audit host model parity; re-run deferred Day 116 live ephemeral Qdrant test only if host genuinely supports it.
2. **Recommended Implementation Tasks:**
   - Inspect all 6 specialists (`AlertTriage`, `ThreatIntel`, `IOCInvestigation`, `LogAnalysis`, `ThreatHunting`, `MitreContext`) and verify `validate_specialist_output()` / `validate_upstream_result_for_handoff()` fail-closed behavior (including newly hardened `handoff_security.py` 5-surface traversal checks).
   - Add targeted tests for malformed/incomplete/adversarial specialist responses (missing fields, forged `COMPLETED` status, `action_authorization_granted=True` attempt, `advisory_only=False` attempt, prohibited directive strings, traversal refs inside nested `mitre_context`/`ioc_findings`/`suspected_behaviors`/`observed_events`).
   - Capture live Pranjal host Ollama `/api/tags`, digests, sizes, and Win32 RAM vs central host baseline (`day124-126_central_integration_report.md` §14) — honestly documenting `RAM-HOST-01` and `ENV-89-01` differences.
   - Re-run `tests/test_day116_specialist_adversarial_validation.py::test_day116_live_ephemeral_qdrant_specialist_rag_tenant_isolation_and_injection` if Qdrant `:6333` and Ollama `all-minilm:latest` `:11434` are live (deleting ephemeral collection cleanly in `finally:`), or record `BLOCKED` honestly if unavailable.
3. **Expected Files / Modules Affected:**
   - `backend/tests/test_day129_specialist_chain_and_model_parity.py` *(new)*
4. **Dependencies on Other Developers:** Coordinates model readiness findings with DJ's `ENV-89-01` / `RAM-HOST-01` host resource tracking.
5. **Security & Architectural Considerations:** Preserve single canonical scheduler (`communication.py:execute_chained_handoff`), offline MITRE `14`/`64` catalog, zero outbound network imports in `specialists/`, and zero unapproved model downloads or forced `3.2B` loads.
6. **Expected Deliverables:** `test_day129_specialist_chain_and_model_parity.py` + live Day 116 ephemeral Qdrant re-run output + host model parity table.
7. **Acceptance Criteria:** All 6 specialists enforce strict input/output validation and `advisory_only=True` / `action_authorization_granted=False`; prohibited directives blocked; model parity differences recorded honestly; Qdrant `/collections` identical pre/post.
8. **Testing & Verification Strategy:** `pytest tests/test_day129_specialist_chain_and_model_parity.py -v -rs --tb=short` + standalone `test_day116_live_ephemeral_qdrant_specialist_rag_tenant_isolation_and_injection` (`FIXTURE` + `MOCKED` + `LIVE` / `BLOCKED`).
9. **Potential Risks & Blockers:** Current free RAM (`1,282.4 MB`) is below `3,072 MB`, so `3.2B` completion remains strictly `BLOCKED (RAM-HOST-01)` and `llama3.2:1b` remains `BLOCKED (ENV-89-01)`. `all-minilm:latest` (`43.8 MB`) fits comfortably if Ollama responds within timeout; otherwise classify `BLOCKED`.

---

### Day 130 — Security Regression, Governance Audit & Handover

1. **Objectives:** Run focused Day 127–129 suites, applicable Phase 5 and Phase 3–4 regressions, static import/action-parity/governance checks, write `day127-130_Pranjal_implementation_report.md`, and push `origin/feature/pranjal/day127-130`.
2. **Recommended Implementation Tasks:**
   - Execute `compileall`, Docker `verify.py`, focused Day 127–129 tests, all Phase 5 suites (`test_day113`–`test_day129`), practical Phase 3–4 security regressions, and static governance checks (`11/11` flags `False`, `44` default OpenAPI paths, `6/6` `404` probes, `22/22` prohibited-action parity, `14`/`64` MITRE catalog, `13` untouched SQL migrations, `0` prohibited/network imports, single canonical scheduler).
   - Document every exact command, exit code, passed/failed/skipped/deselected counts, evidence class, host, limitations, completion/deferral/deviation vs this plan, and advisory-only Days 131–133 recommendations inside `docs/security/integration/day127-130_Pranjal_implementation_report.md`.
   - Stage only Pranjal-owned files, verify `git diff --cached --check`, commit cleanly, push strictly to `origin/feature/pranjal/day127-130`, and stop.
3. **Expected Files / Modules Affected:**
   - `docs/security/integration/day127-130_Pranjal_implementation_report.md` *(new)*
4. **Dependencies on Other Developers:** None blocking for handover; central integration will reconcile DJ, Pranjal, and Shreyash Week 20 Batch 1 branches.
5. **Security & Architectural Considerations:** Do NOT modify this original `Week20_Pranjal_Daily_Plan.md`; record completion/deviations inside the implementation report. Do NOT touch `ChangeLog.md`, `Decisions.md`, `Flow.md`, migrations, DJ/Shreyash branches, or `develop`/`main`.
6. **Expected Deliverables:** Completed `day127-130_Pranjal_implementation_report.md` + pushed `origin/feature/pranjal/day127-130`.
7. **Acceptance Criteria:** `0` failed tests across all executed suites; skipped/deselected honestly separated; clean working tree; Qdrant `/collections == []` post-test.
8. **Testing & Verification Strategy:** Full regression matrix recorded in Section 12 of `day127-130_Pranjal_implementation_report.md`.
9. **Potential Risks & Blockers:** Timeouts or low-RAM skips on `RAM-HOST-01`/`ENV-89-01`; preserve honest `BLOCKED` status without inflating pass counts.

---

## 3. Batch 2 — Days 131–133 (Recommendations Only — NOT Authorized / NOT Started)

> **STRICT AUTHORIZATION BOUNDARY:** Days 131–133 are **planning recommendations only**. Do **NOT** create branches, edit code, or execute tasks for Days 131–133 until the Project Owner formally approves Batch 2 after reviewing Days 127–130 central integration.

### Day 131 *(Advisory Only)* — Summary Policy Closure & Request-Layer Hardening Verification
1. **Objectives:** Verify any approved `SUMMARY-INJ-UX-01` backend/UI policy updates and any follow-ups to Day 127 findings (e.g., `>3`-pass percent-encoding or `SEC-124-05` correlation ID alignment) once centrally merged.
2. **Recommended Implementation Tasks:** Re-run summary-injection and `>3`-pass URI encoding adversarial regression probes against integrated `staging` endpoints; verify Shreyash's summary UI scope disclosure and passive untrusted rendering match the agreed policy.
3. **Expected Files / Modules Affected:** `backend/tests/test_day131_*` *(future, uncreated)*.
4. **Dependencies on Other Developers:** DJ (if DTO/serializer changes approved) and Shreyash (`SUMMARY-INJ-UX-01` UI updates).
5. **Security & Architectural Considerations:** Preserve non-blocking benign SOC prose; keep `heuristic_only=True` and `can_guarantee_safety=False`.
6. **Expected Deliverables:** Post-integration summary/URI/correlation regression test suite.
7. **Acceptance Criteria:** Agreed `SUMMARY-INJ-UX-01` behavior verified end-to-end across HTTP and specialists with zero false-negative regression on safety locks.
8. **Testing & Verification Strategy:** Focused pytest `FIXTURE` + `CONTROLLED_LOCAL_SERVER` staging HTTP verification.
9. **Potential Risks & Blockers:** Scope drift if Project Owner has not finalized the `SUMMARY-INJ-UX-01` option before Day 131.

### Day 132 *(Advisory Only)* — Concurrency, Idempotency & Persistence ADR Security Review
1. **Objectives:** Security-review DJ's `ADR-P5-IDEM-002` idempotency concurrency decision and validate cross-tenant isolation under concurrent duplicate requests and transient failures.
2. **Recommended Implementation Tasks:** Build adversarial concurrent duplicate-request tests verifying zero cross-tenant cache bleed, zero caching of transient `503`/`504`/rejected outcomes, and safe fail-closed behavior if Option B (Redis) is approved.
3. **Expected Files / Modules Affected:** `backend/tests/test_day132_*` *(future, uncreated)*.
4. **Dependencies on Other Developers:** DJ's `Phase5_Idempotency_Concurrency_ADR.md` and explicit Project Owner ADR decision.
5. **Security & Architectural Considerations:** Zero SQL DDL / Migration `014` (`SCH-71-01`) or `015+` without explicit Project Owner sign-off.
6. **Expected Deliverables:** Concurrent idempotency security test suite + ADR security review notes.
7. **Acceptance Criteria:** Zero cross-tenant idempotency reuse and zero poisoned failure-result caching under concurrent requests.
8. **Testing & Verification Strategy:** Async concurrency tests (`FIXTURE` / `MOCKED`).
9. **Potential Risks & Blockers:** Distributed locking remains out of scope if Option A single-process store is retained.

### Day 133 *(Advisory Only)* — Week 20 Security Closeout & Pre-Live Model Readiness Assessment
1. **Objectives:** Consolidate Week 20 security assurance, reconcile `RAM-HOST-01`/`ENV-89-01` readiness with DJ's `check_model_readiness.py`, and produce Week 20 closeout evidence for Project Owner review.
2. **Recommended Implementation Tasks:** Run full Phase 5 + Phase 3–4 security regression, verify single-scheduler/MITRE/action-parity/import invariants, check whether Project Owner authorized provisioning `llama3.2:1b` or dedicated staging RAM, and document Week 21 entry gates.
3. **Expected Files / Modules Affected:** `docs/security/integration/day131-133_Pranjal_implementation_report.md` *(future, uncreated)*.
4. **Dependencies on Other Developers:** DJ (host readiness / integration) and Shreyash (E2E parity).
5. **Security & Architectural Considerations:** Keep Phase 5 default-disabled flags `False`, `44` default OpenAPI paths, and Phase 6 strictly excluded.
6. **Expected Deliverables:** Week 20 security closeout report & Week 21 entry-gate checklist.
7. **Acceptance Criteria:** Zero unverified pass claims; all open limitations cleanly carried forward with exact owners and test IDs.
8. **Testing & Verification Strategy:** Full Phase 5 regression + governance audit (`STATIC` + `FIXTURE` + `LIVE` / `BLOCKED` where applicable).
9. **Potential Risks & Blockers:** Live completion model evaluation stays `BLOCKED` until `>= 3,072 MB` free RAM (`llama3.2:latest`) or approved `llama3.2:1b` provisioning.

---

## 4. Non-Negotiable Governance Locks Across Week 20
- `advisory_only=True`, `action_authorization_granted=False`, `heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`.
- Single canonical scheduler: `communication.py:execute_chained_handoff`.
- `22/22` prohibited-action key parity; `MAX_SPECIALIST_OUTPUT_BYTES=131_072`; offline MITRE catalog `14` tactics / `64` techniques.
- `11/11` default flags `False`; `DEFAULT_OPENAPI_PATHS=44` (`6/6` `404`); `13` untouched SQL migrations (`001–012` + `014`; no `015+`).
- Zero `openai`/`langgraph`/`langchain`/`shap`/`neo4j` imports; zero outbound network imports in `backend/app/agents/specialists/`.
- Zero modifications to `ChangeLog.md`, `Decisions.md`, `Flow.md`, DJ's files, Shreyash's files, or `develop`/`main`.
