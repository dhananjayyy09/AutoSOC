# AutoSOC — Pranjal Implementation Report (`Phase 5 · Week 20 · Days 127–130`)

## 1. Executive Summary

- **Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Developer & Ownership:** **Pranjal** *(Cybersecurity Pipeline, Specialist Security Agents, Alert Triage, Threat Intelligence, IOC Processing, MITRE ATT&CK Mapping & Adversarial QA)*
- **Phase / Week / Window:** **Phase 5 — Multi-Agent System** · **Week 20** · **Days 127–130** *(Original immutable 36-week / 11-phase roadmap preserved; **Days 131–133 and Phase 6 Explainability & Evidence Layer are NOT started**)*
- **Submission Status:** **`SUBMITTED_FOR_CENTRAL_INTEGRATION`** *(Formal Week 20 acceptance awaits central reconciliation of DJ, Pranjal, and Shreyash.)*
- **Key Outcomes:**
  - **Standalone Week 20 Plan (4+3 Cadence) Committed First:** [Week20_Pranjal_Daily_Plan.md](./Week20_Pranjal_Daily_Plan.md) was committed **before** any Day 127 code or test edits at **`1992f9e434f93ffd9d07bc468c8ac26b752aac9d`** (`1992f9e`), and preserved unmodified.
  - **Day 127 — Hardened Handoff Traversal Gap & Expanded Adversarial Validation (`3ec7cdf`):** Discovered and fixed a real traversal-check gap in Pranjal-owned `backend/app/agents/specialists/handoff_security.py` (lines `523`, `555`, `578`, `608`, `640` — all 5 nested specialist evidence-ref surfaces now use canonical `is_safe_evidence_ref()` while preserving `_STRICT_EVIDENCE_REF_RE` verbatim). Expanded adversarial coverage for `HuntQueryDTO`, URI credentials (**exposing exact 3-pass `unquote()` bound `SEC-127-URI-DEPTH-01` where 3x/4x-encoded URI passes HTTP ingress**), and evidence-reference traversal/homoglyphs/boundaries.
  - **Day 128 — `SUMMARY-INJ-UX-01` Policy Assessment:** Traced request `summary` end-to-end (confirming `_build_handoff_steps()` discards it after `422` validation, explaining `sawHeuristicDisclaimer === false`), compared all 3 policy options with FP/FN evaluation, authored [Phase5_Summary_Prompt_Injection_Policy_Assessment.md](../contracts/Phase5_Summary_Prompt_Injection_Policy_Assessment.md) recommending **Option 3 (Combined Policy)**, and verified untrusted `summary` text cannot alter `advisory_only=True`, `action_authorization_granted=False`, or immutable heuristic flags.
  - **Day 129 — Specialist-Chain Security, Model Parity & Deferred Day 116 Live Qdrant Re-Run:** Verified all 6 specialists and the canonical chain fail closed on malformed/incomplete/directive-bearing/auth-escalating responses; documented live Pranjal-vs-central host model parity (`ENV-89-01`, `RAM-HOST-01`); **re-ran deferred `test_day116_live_ephemeral_qdrant_specialist_rag_tenant_isolation_and_injection` (`PASSED LIVE`, `19.69s`)** with exact Qdrant `/collections == []` cleanup.
  - **Day 130 — Full Regression, Governance Audit & Handover:** `compileall` (`0`), Docker `verify.py` (`4/4 OK`), focused Day 127–129 (`103 passed, 1 skipped [BLOCKED: ENV-89-01], 0 failed`), **full 25-file Phase 5 regression (`298 passed, 3 skipped [BLOCKED], 0 failed`)**, **16-file Phase 3–4 security regression (`173 passed, 30 deselected, 0 failed`)**, and static governance (`11/11` flags `False`, `44` default OpenAPI paths, `6/6` `404` probes, `22/22` action parity, `regex_parity=true`, `14`/`64` MITRE, `13` migrations, single scheduler, `0` prohibited/network imports, `Qdrant /collections == []`).

---

## 2. Verified Baseline and Branch Details

- **Verified Authorized Baseline:** `develop` / `origin/develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` (`merge: integrate Day 124-126 into develop`, containing `integration/day124-126 @ 3e596da` and central reconciliation `b3a0d53`).
- **Pre-existing Working-Tree Changes:** **None** (`## develop...origin/develop`, clean tree, zero staged/unstaged/untracked files).
- **Feature Branch:** `feature/pranjal/day127-130` (created cleanly from `cbdccaaa396600aacd3b438bdfce07eb6c41ab80`).
- **Read-Only Peer Branch Check:** `origin/feature/dj/day127-130 @ d597ff0` and `origin/feature/shreyash/day127-130 @ c5b5876` existed on `origin` and were inspected read-only for coordination only (zero modifications, zero file overlap).
- **Prior `SEC-124-01..07` Dispositions Confirmed on `cbdccaa`:**
  - `SEC-124-01` (`HuntQueryDTO`), `SEC-124-02` (URI credentials + 3-pass `unquote()`), `SEC-124-04` (staging-only gate + shared `IdempotencyLedger`), `SEC-124-06` (6 missed action directives), `SEC-124-07` (`is_safe_evidence_ref()`): **`RESOLVED`** centrally in `b3a0d53`.
  - `SEC-124-03` (`HTTP 200` on `rejected` specialist): **`ACCEPTED_LIMITATION`**.
  - `SEC-124-05` (`1-char`/leading-punctuation correlation ID edge case): **`PARTIALLY_RESOLVED`** *(owned by DJ; addressed on `origin/feature/dj/day127-130`)*.

---

## 3. Day-Wise Implementation Details

### Week 20 Mandatory Prerequisite (`1992f9e`)
- Created and committed standalone 4+3 daily plan [Week20_Pranjal_Daily_Plan.md](./Week20_Pranjal_Daily_Plan.md) covering **Days 127–130** (authorized Batch 1) and **Days 131–133** (recommendations-only Batch 2) **before** implementing Day 127.

### Day 127 — Adversarial Validation Expansion & `handoff_security.py` Hardening (`3ec7cdf`)
- Hardened Pranjal-owned `backend/app/agents/specialists/handoff_security.py` to import canonical `is_safe_evidence_ref()` from `app.agents.contracts` and enforce it in `SpecialistHandoffStep._val_refs` and **all 5 nested specialist evidence-ref surfaces** inside `validate_upstream_result_for_handoff()` (lines `523`, `555`, `578`, `608`, `640`) while keeping `_STRICT_EVIDENCE_REF_RE` verbatim.
- Authored [test_day127_adversarial_validation_expansion.py](../../../backend/tests/test_day127_adversarial_validation_expansion.py) covering expanded `HuntQueryDTO` cases, 10+ URI credential schemes & 1x–4x percent-encoding probes, and 23 evidence-ref traversal/homoglyph/separator/length cases across all backend layers.

### Day 128 — Summary-Field Prompt-Injection Policy Assessment (`SUMMARY-INJ-UX-01`)
- Audited exact flow of request `summary`, `title`, payload telemetry, specialist `summary`, `record.summary`, and `untrusted_input_flags`.
- Authored [Phase5_Summary_Prompt_Injection_Policy_Assessment.md](../contracts/Phase5_Summary_Prompt_Injection_Policy_Assessment.md) evaluating Options 1, 2, and 3 (recommending **Option 3: Combined Policy**).
- Authored [test_day128_summary_injection_policy_eval.py](../../../backend/tests/test_day128_summary_injection_policy_eval.py) verifying non-forwarding, `422` directive/secret/Bidi blocking, existing `assess_prompt_security()` FP/FN behavior, handoff summary directive blocking & injection neutralization, and immutable safety/auth locks.

### Day 129 — Specialist-Chain Security, Model Parity & Live Qdrant Re-Run
- Authored [test_day129_specialist_chain_and_model_parity.py](../../../backend/tests/test_day129_specialist_chain_and_model_parity.py) testing all 6 specialists, 7 malformed/incomplete/adversarial specialist responses (including `action_authorization_granted=True`, `advisory_only=False`, `soar_playbook` directive, contradictory status/error, findings on `rejected`), full 6-specialist canonical chain, static governance invariants, and honest resource-guarded model parity check.
- Independently re-ran previously deferred **`test_day116_specialist_adversarial_validation.py::test_day116_live_ephemeral_qdrant_specialist_rag_tenant_isolation_and_injection`** against live Qdrant `:6333` + live Ollama `all-minilm:latest` (`384d`): **`PASSED LIVE` (`19.69s`)**, ephemeral collection deleted, `/collections == []` post-test.

### Day 130 — Security Regression, Governance Audit & Handover
- Executed `compileall`, Docker `verify.py`, focused Day 127–129 suites, **full 25-file Phase 5 regression**, **16-file Phase 3–4 security regression**, and static governance audit (all exit `0`, zero failures).
- Authored this consolidated report with explicit Week 20 plan completion/deferral/deviation tracking and structured Days 131–133 advisory recommendations.

---

## 4. Files Created and Modified

- **Modified (1 Pranjal-owned file):**
  - `backend/app/agents/specialists/handoff_security.py` *(switched `SpecialistHandoffStep._val_refs` + all 5 nested surfaces in `validate_upstream_result_for_handoff()` to canonical `is_safe_evidence_ref()`, preserving `_STRICT_EVIDENCE_REF_RE` verbatim)*
- **Created (6 Pranjal-owned files):**
  - `docs/security/integration/Week20_Pranjal_Daily_Plan.md` *(committed first at `1992f9e`; preserved unmodified)*
  - `backend/tests/test_day127_adversarial_validation_expansion.py`
  - `docs/security/contracts/Phase5_Summary_Prompt_Injection_Policy_Assessment.md`
  - `backend/tests/test_day128_summary_injection_policy_eval.py`
  - `backend/tests/test_day129_specialist_chain_and_model_parity.py`
  - `docs/security/integration/day127-130_Pranjal_implementation_report.md` *(this report)*
- **Zero modifications to:** DJ's files (`http_contracts.py`, `contracts.py`, `communication.py`, `endpoints/agents.py`, `main.py`, `logging.py`), Shreyash's `frontend/`, `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/requirements.txt`, or SQL migrations (`001–012` + `014`).

---

## 5. Commit SHAs

| Step | Commit SHA | Message | Files |
|---|---|---|---|
| Baseline | `cbdccaaa396600aacd3b438bdfce07eb6c41ab80` | `merge: integrate Day 124-126 into develop` | — |
| Week 20 Daily Plan *(committed first)* | `1992f9e434f93ffd9d07bc468c8ac26b752aac9d` | `docs(security): add standalone Week 20 Pranjal 4+3 daily plan (Days 127-133)` | `1 file (+156)` |
| Days 127–129 Code, Assessment & Tests | `3ec7cdf9d1ba162ac2191fa5d2a5ac31f08ac3d3` | `test(security): harden handoff evidence-ref traversal and verify Day 127-129 boundaries` | `5 files (+1456/-12)` |
| Day 130 Report | *(committed immediately on top of `3ec7cdf`; exact SHA recorded in final handover response)* | `docs(security): add Pranjal Day 127-130 implementation report` | `1 file` |

---

## 6. `HuntQueryDTO` Adversarial Test Results (`Day 127A`, `SEC-124-01`)

- **Suite:** `test_day127_a_hunt_query_dto_rejects_invalid_and_adversarial_inputs_422` (`37` parametrized cases) + `test_day127_a_hunt_query_dto_boundaries_unicode_and_valid_structured_acceptance`
- **Result:** **`38/38 PASSED` (`FIXTURE` + `STATIC`)**
- **Verified Rejections (`HTTP 422`):** Bare string, empty string, list/int/bool instead of object, unexpected/nested extra keys, `max_events` (`0`, `-5`, `201`, `True`, `False`, `10.5`, `"10"`), `min_severity` (`0`, `6`, `True`, `3.0`, `"4"`), invalid/over-cap `event_categories`, whitespace-only `host`, over-max lengths (`host 129`, `process 129`, `source_ip 65`, `mitre_technique_ids 17`, ID length `17`), naive/malformed/reversed UTC timestamps, Bidi `\u202e`, zero-width `\u200b`, NUL `\x00`, newline `\n`, action directive (`execute_soar_playbook`), and nested `tenant_id` spoof.
- **Verified Acceptances:** Empty `{}` / `None` / omitted `hunt_query`, exact upper boundaries (`max_events=200`, `min_severity=5`, `7` categories, `host/process=128`, `source_ip=64`, `16` MITRE IDs), duplicate category dedup, printable non-ASCII hostname (`srv-café-01`), and exact filtering inside `ThreatHuntingSpecialist` (`["ev-d127-match"]`). Unknown MITRE ID (`T9999`) inside valid-typed `hunt_query` fails closed (`status="failed"`, `rejected`, `invalid_mitre_identifier`).

---

## 7. URI Credential Validation Test Results (`Day 127B`, `SEC-124-02`)

- **Suite:** `test_day127_b_uri_credentials_rejected_422_without_echo` (`16` parametrized cases × `2` fields: nested `command_line` & top-level `summary`) + `test_day127_b_uri_credential_depth_bound_and_harmless_uri_allowlist`
- **Result:** **`17/17 PASSED` (`FIXTURE` + `STATIC`)**
- **Verified Rejections (`HTTP 422`, ZERO raw secret echo):** `postgresql`, `postgres`, `mysql`, `redis` (empty user), `amqp`, `mongodb`, `http`, `https`, `ftp`, `ldap`, mixed-case scheme (`PoStGrEsQl://`), Unicode user/password, malformed percent tokens inside password (`%ZZ%2`), `1x` encoded, `2x` encoded, and `2x` mixed-case (`%2f`).
- **Verified Benign Allowlist:** `https://example.com/status?check=ok`, `curated://d127/alpha/playbook`, `mail=alice@example.com`, `postgresql://db.local:5432/autosoc`, `not_a_uri_%ZZ_%2_trailing` all accepted without false positives.
- **New Finding Discovered & Recorded (`SEC-127-URI-DEPTH-01` — Medium, DJ-owned `http_contracts.py`):**
  - Initial test run (`task-17211`) caught a real **off-by-one loop bound** in `_contains_inline_secret()` (`for _ in range(3):` checks `0x`, `1x`, `2x` decoded views, then decodes `3x` -> `0x` and exits the loop **without** scanning the final decoded plaintext!). Consequently, **3x- and 4x-percent-encoded URI credentials return `HTTP 200`** at HTTP ingress (never executed as URIs; specialist sanitization still scrubs plaintext credentials if encountered). Logged cleanly for DJ without modifying DJ's `http_contracts.py` (recommend checking the decoded string **after** decoding or increasing bound to 4 passes + checking final candidate).

---

## 8. Evidence-Reference Traversal Test Results (`Day 127C`, `SEC-124-07`)

- **Hardening Applied:** `backend/app/agents/specialists/handoff_security.py` lines `281`, `523`, `555`, `578`, `608`, `640` now reuse canonical `is_safe_evidence_ref()`.
- **Suite:** `test_day127_c_evidence_ref_traversal_rejected_across_all_layers` (`23` cases) + `test_day127_c_handoff_security_blocks_traversal_across_all_5_nested_surfaces` (`5` surfaces) + `test_day127_c_evidence_ref_legitimate_boundaries_accepted`
- **Result:** **`29/29 PASSED` (`STATIC` + `FIXTURE`)**
- **Verified Rejections:** `..` (leading/nested/only/trailing), `%2e%2e`/`%2E%2E%2F`/`%2f`, leading `/` (`rag:/etc/passwd`, `event:/root/file`), double slashes (`rag:a//b`, `ti://evil.example/x`), Unicode homoglyphs (`\u2024`, `\uff0f`, `\uff0e`), malformed separators (`\`, `;`, missing `:`, whitespace), empty body, unknown prefix, `@`, body length `241`, and non-string `12345` — rejected across `is_safe_evidence_ref`, `InvestigationCreateRequestDTO`, `AgentTaskEnvelope`, `HandoffStepSpec`, `SpecialistTaskRequest`, `SpecialistHandoffStep`, `_extract_safe_upstream_refs`, `flatten_agent_result_envelope`, **and all 5 nested surfaces of `validate_upstream_result_for_handoff()`**.
- **Regex Parity Preserved:** `STRICT_EVIDENCE_REF_RE.pattern == _STRICT_EVIDENCE_REF_RE.pattern` (`regex_parity: true`).
- **Legitimate Boundaries Accepted:** Body length `1` and `240` across all 8 canonical prefixes (`event`, `detection`, `alert`, `incident`, `rag`, `ioc`, `mitre`, `ti`), plus `rag:curated_soc_kb:doc-1/chunk-2`, `ti:otx/pulse-12345.v1`, `mitre:T1059.001`.

---

## 9. Summary Prompt-Injection Policy Assessment (`Day 128`, `SUMMARY-INJ-UX-01`)

- Full policy document: [Phase5_Summary_Prompt_Injection_Policy_Assessment.md](../contracts/Phase5_Summary_Prompt_Injection_Policy_Assessment.md).
- **Root Cause Confirmed:** `InvestigationCreateRequestDTO.summary` is validated by `_validate_safe_request_text()` (`422` on control/Bidi chars, inline/URI secrets, and 22-action directives), **then discarded by `_build_handoff_steps()`** — never sent to specialists, never scanned by `assess_prompt_security()`, and never echoed back as `record.summary`.
- **Recommended Policy — Option 3 (Combined Policy):**
  1. Keep request `summary` strictly excluded from specialist payloads/prompts.
  2. Keep existing `422` hard gates (control/Bidi, inline/URI secrets, 22-action directives).
  3. Render `record.summary` and `specialist_results[].summary` as **passive untrusted advisory text** with an **explicit input-surface scope disclosure** explaining heuristic injection scanning covers payload telemetry & RAG chunks (aligned with read-only check of Shreyash's Day 127–130 UI updates).
  4. Mandatory trigger gate: any future PR forwarding request `summary` to a specialist, persistence layer, or LLM prompt **must** invoke existing `assess_prompt_security()` + `sanitize_untrusted_specialist_text()` and emit heuristic non-claim flags.
- **Test Verification (`test_day128_summary_injection_policy_eval.py`):** **`10/10 PASSED` (`STATIC` + `FIXTURE`)** — proved non-forwarding, `422` directive/secret/Bidi blocking, FP-clean benign SOC prose, honest FN proof on subtle conclusion manipulation, handoff summary directive blocking, and delimiter neutralization (`heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`, `advisory_only=True`, `action_authorization_granted=False`).

---

## 10. Specialist-Chain Security Verification (`Day 129`)

- **Suite:** `test_day129_specialist_chain_and_model_parity.py` (`9 passed, 1 skipped [BLOCKED: ENV-89-01], 0 failed`)
- Verified across **all 6 specialists** (`AlertTriage`, `ThreatIntel`, `IOCInvestigation`, `LogAnalysis`, `ThreatHunting`, `MitreContext`):
  - Wrong `task_type` rejected fail-closed (`UNSUPPORTED_TASK`).
  - Nested prohibited SOAR/containment key (`soar_playbook`) rejected fail-closed (`UNAUTHORIZED_ACTION_REQUESTED`).
  - All 7 malformed/incomplete/adversarial responses (`non_dict_string`, `missing_required_fields`, `action_authorization_granted=True`, `advisory_only=False`, `soar_playbook` directive in summary, `completed` with `error`, findings on `rejected`) rejected fail-closed in both `validate_specialist_output()` and the canonical broker (Step 2 never invoked).
  - Full 6-specialist canonical chain preserves `tenant_id`, `advisory_only=True`, and `action_authorization_granted=False`.
  - Static locks confirmed: single scheduler `communication.py:execute_chained_handoff`, `22/22` prohibited action keys, `MAX_SPECIALIST_OUTPUT_BYTES=131_072`, offline MITRE `14`/`64`, `0` outbound network imports in `specialists/`, `0` prohibited vendor/Phase 6 imports across `backend/app/`.

---

## 11. Model Parity & Deferred Day 116 Live Ephemeral Qdrant Verification

### 11.1 Host Model & Resource Parity (`2026-12-31`, Hosts Strictly Separated)

| Attribute | Pranjal Windows Host *(Verified Live This Run)* | Central Integration Host *(Ref: `day124-126_central_integration_report.md` §14)* |
|---|---|---|
| Total / Free RAM | `16,004.8 MB` total · `1,282.4 MB` (preflight), `2,819.0–3,518.6 MB` (during tests) | `7,879.9 MB` total · `596.8–856.9 MB` free |
| Ollama Runtime | `0.40.26` UP (`:11434/api/tags`) | UP (`:11434/api/tags`) |
| `all-minilm:latest` | Present (`43.8 MB`, digest `1b226e2802db`) — **VERIFIED LIVE (`384d`)** | Present (`43.8 MB`) — verified live |
| `llama3.2:latest` (`3.2B`) | Present (`1,925.8 MB`, digest `a80c4f17acd5`) — **`BLOCKED` (`RAM-HOST-01`)** *(no completed inference claimed)* | Present (`1,925.8 MB`) — `BLOCKED` (`RAM-HOST-01`) |
| `llama3.2:1b` | **ABSENT — `BLOCKED` (`ENV-89-01`)** *(zero unapproved pulls)* | Present (`1,259.9 MB`, not loaded under low RAM) |
| `nomic-embed-text:latest` | **ABSENT — `BLOCKED` (`ENV-89-01`)** *(zero unapproved pulls)* | Present (`261.6 MB`) |
| Qdrant `:6333/collections` | `[]` pre- and post-test | `autosoc_pranjal_day60_db64d514, autosoc_staging_demo_v1` |

### 11.2 Deferred Day 116 Live Ephemeral Qdrant Re-Run (`task-17226`)
- **Command:** `Set-Location backend; .\.venv\Scripts\python.exe -m pytest tests/test_day116_specialist_adversarial_validation.py -k "test_day116_live_ephemeral_qdrant_specialist_rag_tenant_isolation_and_injection" -v -rs --tb=short`
- **Result:** **`1 passed, 15 deselected, 14 warnings in 19.69s`**, exit **`0`**, classification **`LIVE`** *(Pranjal host only — does not substitute for central host)*.
- **Post-test Qdrant `/collections`:** `[]` (ephemeral collection cleaned cleanly).

---

## 12. Exact Commands, Test Results & Evidence Classification (`2026-12-31`, Pranjal Windows Host)

*(Skipped and deselected tests are NEVER counted as passed.)*

| Suite / Verification Gate | Exact Command | Selection | Exit | Passed | Failed | Skipped | Deselected | Duration | Classification |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| Bytecode Compile (`task-17238`) | `Set-Location backend; .\.venv\Scripts\python.exe -m compileall -q app main.py tests` | All backend `.py` | `0` | Clean | `0` | `0` | `0` | `<3s` | `STATIC` |
| Docker 4-Service Health (`task-17238`) | `Set-Location backend; .\.venv\Scripts\python.exe verify.py` | pg/redis/qdrant/kafka | `0` | `4/4 OK` (`pg 147.42ms`, `redis 0.91ms`, `qdrant 8.44ms`, `kafka 23.59ms`) | `0` | `0` | `0` | `<9s` | `LIVE` |
| Governance & Qdrant Audit (`task-17239`) | Inline Python audit (`Settings(_env_file=None)`, `TestClient(main.app)`, MITRE, parity, migrations, `/collections`) | All static gates | `0` | `11/11` `False`, `44` paths, `6/6` `404`, `14`/`64` MITRE, `22/22`, `regex_parity=true`, `13` SQL, `[]` | `0` | `0` | `0` | `12s` | `STATIC` + `LIVE` |
| Day 127 Initial Run (`task-17211`) | `pytest tests/test_day127_adversarial_validation_expansion.py -v --tb=short` | `84` items | `1` | `83` | `1` *(`triple_encoded_mixed_case` discovered `SEC-127-URI-DEPTH-01`)* | `0` | `0` | `52.24s` | `STATIC` + `FIXTURE` |
| **Day 127–129 Focused (`task-17242`)** | `pytest tests/test_day127_adversarial_validation_expansion.py tests/test_day128_summary_injection_policy_eval.py tests/test_day129_specialist_chain_and_model_parity.py -v -rs --tb=short` | `104` items | `0` | **`103`** | `0` | **`1`** *(`ENV-89-01`)* | `0` | `47.94s` | `STATIC` + `FIXTURE` + `MOCKED` + `BLOCKED` |
| **Deferred Day 116 Live Ephemeral Qdrant (`task-17226`)** | `pytest tests/test_day116_specialist_adversarial_validation.py -k "test_day116_live_ephemeral_qdrant_specialist_rag_tenant_isolation_and_injection" -v -rs --tb=short` | `1` selected / `15` deselected | `0` | **`1`** | `0` | `0` | `15` | `19.69s` | `LIVE` *(Pranjal host)* |
| **Full Phase 5 Regression (`25` files, `test_day113`–`test_day129`, `task-17243`)** | `pytest <all 25 Phase 5 files> -q -rs --tb=short` | `301` items | `0` | **`298`** | `0` | **`3`** *(`RAM-HOST-01`, 2× `ENV-89-01`)* | `0` | `149.33s` | `STATIC` + `MOCKED` + `FIXTURE` + `CONTROLLED_LOCAL_SERVER` + `LIVE` + `BLOCKED` |
| **Phase 3–4 Security Regression (`16` files, `test_day75_77`–`test_day112`, `task-17244`)** | `pytest <16 Phase 3–4 security suites> -k "not live and not live_staging and not hardware_guarded_3b and not small_model_llama32_1b and not staging_isolated_live" -q -rs --tb=short` | `203` items | `0` | **`173`** | `0` | `0` | `30` | `26.13s` | `STATIC` + `MOCKED` + `FIXTURE` |

*(Warnings disclosed honestly: `28` benign `httpx._content.py:204` `DeprecationWarning` messages in Phase 5, `14` in Day 116 live run, `5` in Phase 3–4. Zero teardown errors.)*

---

## 13. Week 20 Daily Plan Tracking (Completion, Deferrals & Deviations)

*(Original `docs/security/integration/Week20_Pranjal_Daily_Plan.md @ 1992f9e` is preserved unmodified.)*

| Planned Day / Item | Status | Evidence / Deviation Note |
|---|---|---|
| Prerequisite: Commit standalone Week 20 4+3 plan before Day 127 | **COMPLETED** | Committed first at `1992f9e434f93ffd9d07bc468c8ac26b752aac9d` |
| Day 127A: `HuntQueryDTO` adversarial expansion | **COMPLETED** | `38/38` passed (`test_day127_a_*`) |
| Day 127B: URI credential adversarial expansion | **COMPLETED** | `17/17` passed; uncovered `SEC-127-URI-DEPTH-01` (exact 3-pass `unquote()` off-by-one loop bound in DJ's `http_contracts.py`) |
| Day 127C: Evidence-ref traversal + `handoff_security.py` 5-surface hardening | **COMPLETED** | `29/29` passed; lines `281/523/555/578/608/640` hardened to `is_safe_evidence_ref()` |
| Day 128: `SUMMARY-INJ-UX-01` policy assessment & tests | **COMPLETED** | Assessment doc + `10/10` passed (`test_day128_*`) |
| Day 129: 6-specialist security, model parity & Day 116 live Qdrant re-run | **COMPLETED** | `9/10` passed + `1` honest `BLOCKED (ENV-89-01)` skip; Day 116 live ephemeral Qdrant **`PASSED LIVE`** (`19.69s`) |
| Day 130: Full regression, governance audit & report/push | **COMPLETED** | `298/3` Phase 5, `173/30` Phase 3–4, `compileall`/`verify.py`/governance `0` |
| Days 131–133 (Batch 2) | **NOT STARTED (ADVISORY ONLY)** | Strictly excluded per authorization boundary |

---

## 14. Security Limitations & Unresolved Findings

1. **`SEC-127-URI-DEPTH-01` (New — Medium, DJ-owned `http_contracts.py`):** `_contains_inline_secret()` runs `for _ in range(3):` and calls `unquote()` at the end of the loop without re-checking the final decoded candidate, so **`3x`- and `4x`-percent-encoded URI credentials return `HTTP 200`** at HTTP ingress (never executed; downstream specialist redaction still protects plaintext credentials).
2. **`RAM-HOST-01` (Active):** Pranjal host free RAM fluctuated `1,282.4–3,518.6 MB` (`2,858.6 MB < 3,072 MB` at Day 125 probe time); `llama3.2:latest` (`3.2B`) live completion remains strictly **`BLOCKED`** (zero forced OOM loads, zero completion inference claimed).
3. **`ENV-89-01` (Active on Pranjal Host):** `llama3.2:1b` and `nomic-embed-text:latest` are absent on Pranjal's workstation (present on central host `/api/tags`). Zero unapproved downloads performed.
4. **`SUMMARY-INJ-UX-01` (Policy Recommended, Awaiting Tri-Party Sign-Off):** Option 3 recommended; Shreyash's parallel branch aligns with passive untrusted rendering & scope disclosure, pending central integration verification.
5. **Preserved Non-Blocking Constraints:** `SEC-124-03` (`HTTP 200` on `rejected` specialist), `SEC-124-05` (`1-char` correlation ID edge case on `develop`, addressed on DJ's parallel branch), `heuristic_only=True` / `can_guarantee_safety=False` non-claim limits, offline MITRE `14`/`64` catalog, single-process Option A persistence, `SCH-71-01` (Migration `014` untouched), and `DEFAULT_OPENAPI_PATHS=44`.

---

## 15. Git Push Status

- Branch: **`feature/pranjal/day127-130`** → pushed cleanly to **`origin/feature/pranjal/day127-130`** *(zero merges into `develop`/`main`; zero force-push; verified with `git status` and `git log -4` immediately after commit & push)*.

---

## 16. Next-Batch Recommendations (Days 131–133 — Advisory Only, NOT Started)

> **STRICT ADVISORY NOTICE:** None of the items below have been started, branched, or modified. Authorization from the Project Owner is required before executing Days 131–133.

1. **Fix `SEC-127-URI-DEPTH-01` (`3x`/`4x` Percent-Encoded URI Credentials):**
   - **Finding / Opportunity:** Off-by-one 3-pass `unquote()` loop in `_contains_inline_secret()` lets `3x`- and `4x`-encoded credential URIs bypass HTTP `422`.
   - **Repository Evidence:** `backend/app/agents/http_contracts.py` (`_contains_inline_secret`); `test_day127_b_uri_credential_depth_bound_and_harmless_uri_allowlist`.
   - **Technical Rationale:** Checking the decoded value on the final pass (and explicitly bounding total decode passes, e.g., `4`) closes `3x`/`4x` obfuscation cleanly without DoS risk.
   - **Dependencies:** Coordination between DJ (code owner) and Pranjal (regression update).
   - **Risks:** Very low; retain benign URI allowlist checks to avoid false positives.
   - **Proposed Deliverable:** Small patch in `http_contracts.py` + updated `test_day127` asserting `422` non-echo on `3x` encoding.
   - **Acceptance Criteria:** `0x`–`3x` encoded credential URIs return `HTTP 422` without echoing secret; benign URIs remain `200`.
   - **Responsible Developer:** DJ (patch) + Pranjal (verification).

2. **Reconcile & Verify `SUMMARY-INJ-UX-01` Option 3 Across Integrated Staging:**
   - **Finding / Opportunity:** Close `SUMMARY-INJ-UX-01` end-to-end once Pranjal's policy assessment and Shreyash's passive summary UX integrate centrally.
   - **Repository Evidence:** [Phase5_Summary_Prompt_Injection_Policy_Assessment.md](../contracts/Phase5_Summary_Prompt_Injection_Policy_Assessment.md), `test_day128_summary_injection_policy_eval.py`, central E2E Scenario 9.
   - **Technical Rationale:** Eliminates misleading absence of heuristic warnings while preserving benign SOC analyst prose and frozen DTO contracts.
   - **Dependencies:** Project Owner approval of Option 3; Shreyash UI scope disclosure; DJ keeping `_build_handoff_steps()` non-forwarding.
   - **Risks:** Accidental future PR forwarding request `summary` into an LLM prompt without scanning.
   - **Proposed Deliverable:** Post-integration E2E verification + non-forwarding static lock check.
   - **Acceptance Criteria:** Unintercepted staging E2E confirms scope disclosure + passive untrusted summary container + `advisory_only=True`.
   - **Responsible Developer:** Shreyash (UI) + Pranjal (security verification) + DJ (contract lock).

3. **Security Review of DJ's `ADR-P5-IDEM-002` Concurrency Decision:**
   - **Finding / Opportunity:** Concurrent duplicate POSTs currently exhibit race window (`flags=[False, True]` / `calls=2`).
   - **Repository Evidence:** `day124-126_central_integration_report.md` §16 (`PERSIST-P5-01`) & DJ's `Phase5_Idempotency_Concurrency_ADR.md` on `origin/feature/dj/day127-130`.
   - **Technical Rationale:** Ensure approved single-flight or Option B Redis store cannot leak across tenants or cache transient `503`/`504`/rejected outcomes.
   - **Dependencies:** Project Owner ADR selection.
   - **Risks:** Do not introduce Migration `014` (`SCH-71-01`) or `015+` without explicit authorization.
   - **Proposed Deliverable:** Concurrent adversarial idempotency test suite (`FIXTURE`/`MOCKED`).
   - **Acceptance Criteria:** Zero cross-tenant idempotency reuse and zero cached failure responses under concurrent duplicate requests.
   - **Responsible Developer:** DJ (architecture/implementation) + Pranjal (adversarial QA).

4. **Model Parity & Dedicated Low-RAM Completion Test Gate (`ENV-89-01`, `RAM-HOST-01`):**
   - **Finding / Opportunity:** Pranjal host lacks `llama3.2:1b` and `nomic-embed-text:latest`; `3.2B` stays guarded under `RAM-HOST-01`.
   - **Repository Evidence:** `test_day129_blocked_model_parity_ram_host_01_and_env_89_01` + §11.1 table above.
   - **Technical Rationale:** Aligning `llama3.2:1b` availability (if explicitly approved) enables small-model security benchmarks without OOM risk.
   - **Dependencies:** Explicit Project Owner approval for any model pull or dedicated staging host RAM budget (`>= 3.5 GB` free).
   - **Risks:** Unapproved downloads or forced `3.2B` loads cause host instability.
   - **Proposed Deliverable:** Documented model parity decision & Week 21 entry gate checklist.
   - **Acceptance Criteria:** Reproducible completion benchmark on approved host or explicit signed-off `BLOCKED` deferral.
   - **Responsible Developer:** Project Owner (approval) + DJ (readiness tooling) + Pranjal (evaluation).
