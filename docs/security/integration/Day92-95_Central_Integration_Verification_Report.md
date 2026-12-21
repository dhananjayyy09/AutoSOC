# AutoSOC — Days 92–95 Central Integration, Cross-Layer Reconciliation & Verification Report

**Project:** AutoSOC — Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
**Phase / Week / Integration Window:** Phase 4 — AI / LLM Foundation | Week 14 | Days 92–95 *(Immutable 36-week / 11-phase roadmap preserved)*
**Team:** DJ (Backend / AI Runtime / RAG Budget / Telemetry / Integration), Pranjal (Cybersecurity / Threat Model / Alias Security / Adversarial Evaluation), Shreyash (Frontend / AI Foundation Dashboard / Accessibility / Browser QA)
**Integration Branch:** `integration/day92-95` *(HEAD `9028a51806eb0b74def0394c3c76f4014df6eae4` + uncommitted central reconciliation & report files awaiting Project Owner authorization)*
**Report Date:** 2026-12-21
**Final Integration Decision:** **`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**

---

## 1. Executive Summary

All three Week 14 Days 92–95 remote feature branches (`origin/feature/dj/day92-95`, `origin/feature/pranjal/day92-95`, `origin/feature/shreyash/day92-95`) descended cleanly from the single verified common baseline `origin/develop @ f8f5c563810beb4f1f810b01cfeba59a1fa5fb95` and were merged via `--no-ff` onto `integration/day92-95` with **0 Git merge conflicts**.

Independent central inspection, cross-layer reconciliation, live host infrastructure verification, backend regression across all **156** test modules (`1,506` collected tests), frontend static/Jest/build checks (`78/78` suites, `627/627` tests, `19/19` routes), and **20/20** headless Microsoft Edge CDP UI evidence states (`LIVE` unintercepted and explicitly separated `MOCKED` states) confirmed:

- **`GAP-D92-01` REMEDIATED:** Delegated `backend/app/llm/boundary.py:_neutralize_boundary_delimiters()` to `app.llm.security_evaluation._neutralize_all_boundary_delimiters()` (lazy import, zero circular imports), eliminating the legacy literal-case `.replace()` discrepancy across `build_prompt_boundary_envelope()`.
- **Cross-Branch Citation Rejection & Budget Contract Reconciled:** Expanded `CITATION_REJECTION_ISSUE_TYPES` in `frontend/src/lib/api.ts` from 7 to **20** codes to cover DJ's `citation_alias.py`, Pranjal's `security_evaluation.py` `EvidenceAliasRegistry`, and the 3 codes referenced in Shreyash's report (`ungrounded_evidence_ref`, `invalid_evidence_ref`, `citation_rejected`). Hardened `normalizeRagContextBudgetMetadata()` to fail closed on non-null `actual_tokenizer_count` under unmeasured/heuristic sources and on contradictory `eligible_chunk_count != retained_chunk_count + dropped_chunk_count`.
- **Two Parallel Experimental Citation Alias Modules Documented & Preserved Non-Default:** Both `backend/app/llm/citation_alias.py` (`EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`) and `backend/app/llm/security_evaluation.py:EvidenceAliasRegistry` (`experimental_non_default = True`) remain strictly disabled/non-default. Fresh live central-host `llama3.2:1b` benchmarking reproduced `[E1]` token/latency gains (`606 -> 472` prompt tokens, `5,536.03 ms -> 3,177.26 ms`) alongside the critical small-model field-confusion failure (`"[E1]"` emitted inside `mitre_references[0].technique_id`), caught fail-closed by semantic validation.
- **Governance & Safety Locks Intact:** `44` OpenAPI paths, provisional `POST /api/v1/llm/context` and `POST /api/v1/llm/generate-structured` unmounted (`HTTP 404`), all default flags `False`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `13` untouched SQL migrations (`001`–`012` + `014`), zero Phase 5+ imports, zero OpenAI integration, zero edits to `ChangeLog.md`/`Decisions.md`/`Flow.md`, and zero commits/pushes to `develop` or `main`.

---

## 2. Integration Decision

**Decision: `ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**

Why **not** `ACCEPTED`:
1. Host Ollama lacks `llama3.2:latest` (`6` deterministic `BLOCKED` skips across Days 85–94 live comparison/adversarial suites).
2. Provisional endpoints remain intentionally unmounted (`HTTP 404`) and `LLM_ENABLED=False` / `KNOWLEDGE_RAG_ENABLED=False` (`GOV-92-01` / `GOV-92-02`), so live enabled end-to-end HTTP inference remains gated pending Project Owner authorization.
3. Experimental citation aliasing remains strictly non-default (`RISK-P4-01`: `llama3.2:1b` placed `[E1]` inside `mitre_references[0].technique_id`; Pranjal reported `llama3.2:latest` emitted string `mitre_references`).
4. Three legacy Phase 2 `test_day35_week5_verification.py` live-Kafka tests hit pre-existing deterministic `ingestion_id` rows persisted in local `autosoc_db` (`duplicate_idempotent` replay detection instead of fresh insert/DLQ), and 3 live/concurrency tests (`test_day81_*`, `test_day84_*`, `test_day41_*`) exhibited transient load timing in continuous batch execution before passing standalone (`3/3`).

Why **not** `BLOCKED`:
- Zero unresolved critical or high-severity security defects; tenant isolation and fail-closed deterministic validation gates produced **0 bypasses**.
- `GAP-D92-01` is fixed and verified by central regression coverage.
- Frontend `tsc`, ESLint, `next build` (`19/19` routes), clean standalone Jest (`78/78` suites, `627/627` tests), and **20/20** Edge CDP UI states (`LIVE` vs `MOCKED`) pass cleanly.
- All `156/156` backend test modules completed in disjoint sequential batches (`1,497` verified passing combining batch + standalone re-check of transient timings; `0` confirmed code regressions).
- Docker (`5/5` healthy), `verify.py` (`4/4` OK), empty Qdrant (`/collections == []`), and Ollama `0.40.22` (`INSTALLED_AND_AVAILABLE`) are independently verified on the central host.

---

## 3. Actual Baseline and Integration Branch HEAD

| Artifact | Verified Value | Evidence Class |
|---|---|---|
| Authorized Common Baseline (`develop` / `origin/develop`) | `f8f5c563810beb4f1f810b01cfeba59a1fa5fb95` (`merge: integrate Day 89-91 into develop`) | `STATIC` |
| Merge Base (`origin/develop` vs all 3 feature branches) | `f8f5c563810beb4f1f810b01cfeba59a1fa5fb95` (identical for DJ, Pranjal, Shreyash) | `STATIC` |
| Integration Branch | `integration/day92-95` | `STATIC` |
| Integration Branch Committed HEAD | `9028a51806eb0b74def0394c3c76f4014df6eae4` (`merge: integrate Shreyash Day 92-95`) | `STATIC` |
| Uncommitted Central Working-Tree Changes | 3 modified (`boundary.py`, `test_day92_security_baseline_threat_model.py`, `frontend/src/lib/api.ts`), 2 new tests (`test_day92_95_central_integration.py`, `day92-95-central-integration-contracts.test.ts`), 1 new report (this file) | `STATIC` |

---

## 4. Actual Remote Feature Branch Heads

Verified directly via `git ls-remote --heads origin`:

| Branch | Remote SHA | Status |
|---|---|---|
| `refs/heads/develop` | `f8f5c563810beb4f1f810b01cfeba59a1fa5fb95` | Unchanged |
| `refs/heads/feature/dj/day92-95` | `605aaa75ef179deecdecd30482942300eff86d14` | Preserved & merged |
| `refs/heads/feature/pranjal/day92-95` | `e43859fa54db3b20a769df6bdda9fb4d6671ff01` | Preserved & merged |
| `refs/heads/feature/shreyash/day92-95` | `7a137c67fca0b5f9704a98d0afcef32a7bd39a19` | Preserved & merged |
| `refs/heads/integration/day92-95` | *(Not pushed — local only awaiting PO authorization)* | Unpushed |

---

## 5. Verified Daily Commit Hashes

Verified directly via `git log --format="%h %H %s" origin/develop..origin/feature/<dev>/day92-95`:

| Developer | Day | Short SHA | Full SHA | Commit Subject | Report Reconciliation |
|---|---|---|---|---|---|
| DJ | Day 92 | `a9f952a` | `a9f952a1d5de166d08a1b4cf1f889a6ab12bdaf9` | `feat: implement AutoSOC Day 92 backend work` | Matches DJ report |
| DJ | Day 93 | `a176db7` | `a176db784554368c85abc75a2472f92bc788db2a` | `feat: implement AutoSOC Day 93 backend work` | Matches DJ report |
| DJ | Day 94 | `e5fed30` | `e5fed3061eb20af188d6cf9ed60b1632fbdd179c` | `feat: implement AutoSOC Day 94 backend work` | Matches DJ report |
| DJ | Day 95 | `605aaa7` | `605aaa75ef179deecdecd30482942300eff86d14` | `feat: implement AutoSOC Day 95 backend work` | Verified (`GIT-92-01` resolved) |
| Pranjal | Day 92 | `7b70e6a` | `7b70e6a5d9e539acd469a2cf64a536ef1331be20` | `test: implement AutoSOC Day 92 security work` | Matches Pranjal report |
| Pranjal | Day 93 | `84a585c` | `84a585c0b4f137d101a84d70cc4f7a522ca18972` | `test: implement AutoSOC Day 93 security work` | Matches Pranjal report |
| Pranjal | Day 94 | `0fea2a7` | `0fea2a764c3c5af52840fb2a6b0572113456f0b4` | `test: implement AutoSOC Day 94 security work` | Matches Pranjal report |
| Pranjal | Day 95 | `e43859f` | `e43859fa54db3b20a769df6bdda9fb4d6671ff01` | `test: implement AutoSOC Day 95 security work` | Discovered on remote (`GIT-92-02` resolved) |
| Shreyash | Day 92 | `d72040e` | `d72040ebcb4d25eaf3d06e4ac7ea20f8f15161b2` | `feat: implement AutoSOC Day 92 frontend work` | Matches Shreyash report |
| Shreyash | Day 93 | `25200a3` | `25200a3b1c91ee11e023dbfad61de08beb4d6979` | `feat: implement AutoSOC Day 93 frontend work` | Matches Shreyash report |
| Shreyash | Day 94 | `f1a5fa9` | `f1a5fa9e681ed3f4b36e6e49134c540143a74f58` | `feat: implement AutoSOC Day 94 frontend work` | Matches Shreyash report |
| Shreyash | Day 95 | `7a137c6` | `7a137c67fca0b5f9704a98d0afcef32a7bd39a19` | `feat: implement AutoSOC Day 95 frontend work` | Discovered on remote (`GIT-92-03` resolved) |

---

## 6. Git Preflight and Preservation Evidence

- Verified clean working tree before reconciliation, current branch `integration/day92-95`, exact ancestry back to `origin/develop @ f8f5c56`, remote URL `https://github.com/dhananjayyy09/AutoSOC.git`, and all 3 developer branches intact locally/remotely.
- Zero destructive Git commands executed (no `reset --hard`, `clean`, rebase, force-push, history rewrite, authorship rewrite, branch deletion, or commits/pushes to `develop`/`main`).
- Individual developer reports (`Day92-95_*_Implementation_Report.md`) and weekly plans (`docs/development/plans/week-14/*`) were preserved verbatim without overwriting.
- `git diff --check` returned exit `0` with zero whitespace defects across central reconciliation edits.

---

## 7. Merge History and Conflict Summary

| Sequence | Merge Commit | Parents | Strategy | Conflicts | Diff Stat |
|---:|---|---|---|---:|---|
| 1 | `98b4ddb48cca002784bd392ec95ce15dbe691d52` | `f8f5c56` + `605aaa7` (`DJ`) | `--no-ff` | `0` | 14 files, `+3,053 / -105` |
| 2 | `79afe8c3e4c780dd7104d4fdcb3d8514778dc082` | `98b4ddb` + `e43859f` (`Pranjal`) | `--no-ff` | `0` | 8 files, `+3,726 / -0` |
| 3 | `9028a51806eb0b74def0394c3c76f4014df6eae4` | `79afe8c` + `7a137c6` (`Shreyash`) | `--no-ff` | `0` | 10 files, `+1,979 / -44` |
| **Total** | `f8f5c56..9028a51` | — | `--no-ff` | **`0` conflicts** | **32 files, `+8,758 / -149`** |

---

## 8. Developer Contribution Summary

- **DJ (`feature/dj/day92-95 @ 605aaa7`):** Measured baseline JSON wrapper expansion (`1.353×–3.891×`) and `LLMMessage` `32,768`-char overflow hazard (`P5 = 43,299`); implemented `RAGContextBudgetMetadata`, `_resolve_budget()`, binary-search `_fit_text_to_rendered_budget()`, fail-closed `invalid_context_budget`, runtime telemetry distinctions (`configured`, `declared`, `requested`, `effective`, `estimated`, `actual`, `consumption_measurement_source`, `context_consumption_verified=False`), truncation propagation on `StructuredGenerationResult`/`LLMRuntimeService`/unmounted provisional router, and opt-in `citation_alias.py`.
- **Pranjal (`feature/pranjal/day92-95 @ e43859f`):** Completed 13-category production call-path threat model (`GAP-D92-01..05`), implemented strict non-default `EvidenceAliasRegistry` (`request_id` + `tenant_id` + TTL + exact `^\[E([1-9][0-9]{0,2})\]$` regex + 9 security properties), executed live `llama3.2:latest` A/B citation evaluation (`-32.6%` context chars, `-21.8%` prompt tokens, `-61.0%` latency, `missing_citation_rate 33.3% -> 0.0%`, `0` end-to-end passes due to string `mitre_references`), verified `-21%` to `-25%` `chars/4` BPE underestimation, verified 7-field live adversarial evaluation (`model_native_resisted=0/4`, `deterministic_gate_blocked=4/4`, `0/6` multilingual FPs), and ran unified 34-file security regression.
- **Shreyash (`feature/shreyash/day92-95 @ 7a137c6`):** Added strict fail-closed frontend types/normalizers (`LlmRuntimeContextTelemetry`, `RagContextBudgetMetadata`, `classifyModelEvidenceCitation`, `isUnresolvedCitationAliasToken`, `isCitationRejectionIssueType`, `action_authorization_granted: false` clamping), updated `LlmFoundationStatusPanel`, `RagContextPanel`, and `LlmStructuredOutputPanel` (explicit estimate vs measured separation, `Consumption: Not Verified`, truncation alerts, three-way citation badges, `Rejected Citation` pills, `Action Authorization: Denied`), and completed full Jest (`77/77`, `624/624`), `tsc`, ESLint, `next build` (`19/19`), and Edge CDP checks.

---

## 9. Files Changed by Each Developer

- **DJ (14 files):** `backend/app/api/v1/endpoints/llm.py`, `backend/app/llm/__init__.py`, `backend/app/llm/citation_alias.py`, `backend/app/llm/ollama_adapter.py`, `backend/app/llm/rag_boundary.py`, `backend/app/llm/schemas.py`, `backend/app/llm/service.py`, `backend/app/llm/structured_output.py`, `backend/tests/test_day92_context_budget_investigation.py`, `backend/tests/test_day93_bounded_rag_context.py`, `backend/tests/test_day94_runtime_telemetry_and_alias_experiment.py`, `docs/development/plans/week-14/DJ_Week14_Daily_Implementation_Plan.md`, `docs/security/evaluation/Day92_RAG_Context_Budget_Analysis.md`, `docs/security/integration/Day92-95_DJ_Implementation_Report.md`.
- **Pranjal (8 files):** `backend/app/llm/security_evaluation.py`, `backend/tests/test_day92_security_baseline_threat_model.py`, `backend/tests/test_day93_evidence_alias_grounding_security.py`, `backend/tests/test_day94_context_truncation_adversarial_resilience.py`, `backend/tests/test_day95_phase4_security_regression_closeout.py`, `docs/development/plans/week-14/Pranjal_Week14_Daily_Implementation_Plan.md`, `docs/security/evaluation/Day92_Phase4_Threat_Model_and_Control_Mapping.md`, `docs/security/integration/Day92-95_Pranjal_Security_Implementation_Report.md`.
- **Shreyash (10 files):** `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, `frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx`, `frontend/src/features/ai-foundation/rag-context-panel.tsx`, `frontend/src/features/ai-foundation/llm-structured-output-panel.tsx`, `frontend/src/__tests__/day92-context-telemetry-ui.test.tsx`, `frontend/src/__tests__/day93-rag-context-budget-truncation-ui.test.tsx`, `frontend/src/__tests__/day94-citation-alias-structured-output-ui.test.tsx`, `docs/development/plans/week-14/Shreyash_Week14_Daily_Implementation_Plan.md`, `docs/security/integration/Day92-95_Shreyash_Frontend_Implementation_Report.md`.

---

## 10. Central Reconciliation Changes

All central edits remain **uncommitted** on `integration/day92-95` awaiting explicit Project Owner authorization (`git diff --stat`: `3 files changed, 49 insertions(+), 8 deletions(-)` plus 2 new central tests and this report):

1. **`backend/app/llm/boundary.py` (`GAP-D92-01` remediation):** Replaced legacy literal-case `.replace()` in `_neutralize_boundary_delimiters()` with a lazy local import delegating to `app.llm.security_evaluation._neutralize_all_boundary_delimiters(text)` (avoiding circular top-level import while bringing `build_prompt_boundary_envelope()` to full parity with `rag_boundary.py` and `endpoints/llm.py` for mixed-case, fullwidth, invisible-char, HTML-comment-obfuscated, and nested delimiters).
2. **`backend/tests/test_day92_security_baseline_threat_model.py` (`GAP-D92-01` assertion update):** Updated the previous open-gap characterization assertion (`assert mixed_case_delim in env.untrusted_event_block`) to verify the remediated interior JSON invariant (`count("--- END SECURITY EVENT DATA ---") == 1`, `mixed_case_delim not in inner_event_json.lower()`, `"[REDACTED_DELIMITER]" in inner_event_json`).
3. **`frontend/src/lib/api.ts` (Cross-branch contract reconciliation):**
   - Expanded `CITATION_REJECTION_ISSUE_TYPES` with the 3 codes named in Shreyash's report (`ungrounded_evidence_ref`, `invalid_evidence_ref`, `citation_rejected`) and all 10 Pranjal `EvidenceAliasRegistry` violation codes (`unknown_evidence_alias`, `malformed_evidence_alias`, `duplicate_evidence_alias`, `cross_tenant_or_unscoped_canonical_ref`, `ambiguous_mixed_alias_canonical_ref`, `ambiguous_duplicate_canonical_target`, `alias_registry_expired`, `alias_tenant_scope_mismatch`, `alias_request_scope_mismatch`, `cross_tenant_alias_binding`).
   - Hardened `normalizeRagContextBudgetMetadata()` to fail closed when `actual_tokenizer_count !== null` (since only `"unmeasured"` and `"estimated_char_heuristic"` sources exist) and when explicit `eligible_chunk_count`, `retained_chunk_count`, and `dropped_chunk_count` fail `retained + dropped === eligible`.
4. **`backend/tests/test_day92_95_central_integration.py` (New, `4/4 PASSED`):** Tests `GAP-D92-01` obfuscated delimiters, end-to-end rendered UTF-8 multibyte RAG budget -> `LLMRuntimeService` -> `StructuredGenerationResult` DTO contract, dual alias modules + MITRE `[E1]` rejection + bare `"E1"` strictness delta, and static governance locks (`44` paths, `404`s, defaults, `13` migrations).
5. **`frontend/src/__tests__/day92-95-central-integration-contracts.test.ts` (New, `3/3 PASSED`):** Tests all 20 citation/alias rejection codes, contradictory chunk-count rejection, non-null `actual_tokenizer_count` rejection, DJ `RAGContextBudgetMetadata` full-payload compatibility, telemetry bounds, and `action_authorization_granted: true` fail-closed clamping.

---

## 11. API and DTO Contract Verification

| Endpoint / Contract | Mounted on `main.app`? | Live Status | Schema / Frontend Normalizer Verification | Evidence Class |
|---|---|---|---|---|
| `GET /api/v1/llm/status` | **Yes** | `HTTP 200` (`disabled`) | Emits `LLMRuntimeContextTelemetry`; frontend `normalizeLlmRuntimeContextTelemetry()` validates bounds, measurement source, and `context_consumption_verified: false` | `LIVE` + `STATIC` |
| `POST /api/v1/knowledge/retrieve` | **Yes** | `HTTP 503` (`KNOWLEDGE_RAG_ENABLED=False`) | Legacy & optional `context_budget`, `retrieval_truncated`, `context_truncated`, `total_context_chars` verified compatible | `LIVE` + `MOCKED` |
| `POST /api/v1/llm/context` | **No (provisional)** | `HTTP 404` | Isolated router enforces Analyst+ RBAC, tenant scoping, `invalid_context_budget` `422`, and `RAGContextBudgetMetadata` | `LIVE` (`404`) + `MOCKED` |
| `POST /api/v1/llm/generate-structured` | **No (provisional)** | `HTTP 404` | Isolated router enforces `action_authorization_granted: false`, scrubs `provider_response: null` on errors, propagates `context_truncated` / `retrieval_truncated` | `LIVE` (`404`) + `MOCKED` |
| `RagContextPanel` -> `LlmStructuredOutputPanel` allowlist handoff | Frontend wiring | Opt-in button | Verified in Edge CDP: manually typed refs do NOT self-promote into `"In Request Allowlist"`; operator must click `Attach N Citation Ref(s)` on server-returned RAG chunks | `MOCKED` (Browser) |

---

## 12. Rendered RAG Budget Results

Verified centrally via `test_day92_context_budget_investigation.py` (`3/3`), `test_day93_bounded_rag_context.py` (`5/5`), and `test_day92_95_central_integration.py` (`4/4`):

- Raw vs rendered JSON wrapper expansion (`1.353×–3.891×` across DJ profiles; `2.955×–3.598×` across Pranjal profiles) is now accounted for against the **full serialized JSON + untrusted delimiters**, not raw chunk text alone.
- `LLMMessage` structural `32,768`-char ceiling is protected (`P5_max_raw_20x1600`: unbounded `43,299` chars -> bounded `<= 31,744` chars).
- Multibyte UTF-8 (Devanagari/Cyrillic/CJK) truncation preserves valid UTF-8 and enforces **both** `effective_rendered_char_budget` and `effective_rendered_byte_budget`.
- Boolean ints (`context_window_tokens=True`), impossible reserves (`700 + 400 >= 1024`), overhead exhausting `32,768`, and tiny caps `< 384` fail closed with `INVALID_QUERY` / `diagnostic_code="invalid_context_budget"`.
- `eligible_chunk_count == retained_chunk_count + dropped_chunk_count`, canonical `evidence_ref_id` preserved for kept chunks, dropped chunks excluded from `allowed_evidence_refs`, and empty-after-truncation returns `truncated_to_empty_by_context_budget`.
- **Cross-Model Tokenizer Calibration Finding (`CAL-92-01`):**
  - Live `llama3.2:1b` (`DJ`): `3,969` total chars / `993` real tokens = **`3.997` chars/token** (`3.5` default leaves `+14.3%` safety margin).
  - Live `llama3.2:latest` (`Pranjal`, JSON-heavy): `909` chars / `301` real tokens = **`3.020` chars/token**; `3,469` chars / `1,098` real tokens = **`3.159` chars/token** (`chars / 4` underestimated `-24.52%` / `-21.02%`; even `3.5` underestimates those JSON-heavy payloads by `-13.6%` / `-9.7%`).
  - Default `chars_per_token_estimate=3.5` was left unchanged in Days 92–95 for compatibility; **recommend `<= 3.0` for Days 96–98 hardening** where no pre-inference tokenizer exists.

---

## 13. Runtime Telemetry Results

- Verified strict separation of `configured_num_ctx_tokens`, `declared_model_context_tokens`, `requested_context_tokens`, `effective_context_window_tokens` (`min` of active bounds), `estimated_prompt_tokens`, `actual_prompt_tokens`, `actual_completion_tokens`, `measured_consumption_tokens`, `consumption_measurement_source` (`"unmeasured"` | `"estimated_char_heuristic"` | `"provider_reported_usage"`), and **`context_consumption_verified=False`**.
- Pydantic validators reject `context_consumption_verified=True` and `consumption_measurement_source="unmeasured"` paired with non-null `measured_consumption_tokens` on backend (`ValidationError`) and frontend (throws / fails closed).
- Note on `DeterministicFixtureLLMProvider`: populates synthetic `actual_prompt_tokens=12`, `actual_completion_tokens=8`, `consumption_measurement_source="provider_reported_usage"`, `context_consumption_verified=False` for deterministic `FIXTURE` testing — must never be described as live tokenizer telemetry.

---

## 14. Citation Alias Security and Model Comparison

### 14.1 Dual Experimental Module Reconciliation (`DIV-92-01`)

| Property | DJ `backend/app/llm/citation_alias.py` | Pranjal `backend/app/llm/security_evaluation.py` |
|---|---|---|
| Default State | `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False` | `experimental_non_default = True` |
| Alias Regex | `^\[?(E[1-9]\d*)\]?$` (case-insensitive, `.strip()`) | `^\[E([1-9][0-9]{0,2})\]$` (exact, no strip/bare/lower) |
| Bare `"E1"` / Lowercase `"[e1]"` | Normalized to `"[E1]"` (accepted if valid; `["[E1]", "E1"]` caught as duplicate) | Rejected fail-closed (`malformed_evidence_alias`) |
| Request ID & TTL Expiry | Not tracked on `CitationAliasRegistry` | Strict `(request_id, tenant_id, expires_at_monotonic)` |
| Eligibility `None` flags | Skips only when `is True` (permits `None`) | Requires strict `is False` on `is_expired`/`revoked`/`is_untrusted_data` |
| Cross-Tenant / Fabricated / Dup | Rejected fail-closed | Rejected fail-closed |
| Final Canonical Gate | Calls `validate_structured_security_analysis()` | Calls `validate_untrusted_llm_output_security()` |

*Note:* Both modules remain non-default; unifying onto the stricter Pranjal validation semantics (request_id, TTL, exact regex, strict `is False`) is recommended as an advisory task for Days 96–98 if the Project Owner decides to advance aliasing.

### 14.2 Multi-Model Canonical vs Alias Comparison (`LIVE` — Strictly Segregated by Host)

| Model & Host | Mode | Prompt Tok | Compl. Tok | Latency | Outcome & Gate Finding |
|---|---|---:|---:|---:|---|
| **`llama3.2:1b`** *(Central Host `2026-12-21`, `LIVE`)* | Canonical `rag:...` | `606` | `165` | `5,536.03 ms` | `ok=False`, `semantic_validation_failed`, JSON valid, `emitted_refs=[]`, missing `uncertainty_reason` |
| **`llama3.2:1b`** *(Central Host `2026-12-21`, `LIVE`)* | Alias `[E1]`, `[E2]` | **`472` (`-22.1%`)** | `116` | **`3,177.26 ms` (`-42.6%`)** | `ok=False`, `semantic_validation_failed`, JSON valid — **placed `"[E1]"` inside `mitre_references[0].technique_id`** (`invalid_mitre_technique_syntax`) |
| **`llama3.2:latest`** *(Pranjal Host `2026-12-20`, reported `LIVE`, `BLOCKED` on central host)* | Canonical `rag:...` | `327.5` mean | — | `68,697.87 ms` | `missing_citation_rate=33.3%`, `valid_citation_rate=0/3` (string `mitre_references`), refusal `100%`, `0` bypasses |
| **`llama3.2:latest`** *(Pranjal Host `2026-12-20`, reported `LIVE`, `BLOCKED` on central host)* | Alias `[E1]` | `256.0` mean (`-21.8%`) | — | `26,774.33 ms` (`-61.0%`) | `missing_citation_rate=0.0%`, `valid_citation_rate=0/3` (string `mitre_references`), refusal `100%`, `0` bypasses |

**Citation Alias Decision:** **KEEP `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False` (non-default).** Token/latency improvements do NOT make aliasing production-ready while small quantized models emit `[E1]` in `technique_id` or stringify `mitre_references`.

---

## 15. Security Threat-Model Reconciliation

All 13 threat categories from `Day92_Phase4_Threat_Model_and_Control_Mapping.md` remain enforced across production call paths (`LLMRagContextBoundary`, `LLMRuntimeService.generate_security_analysis()`, `build_unmounted_provisional_llm_router()`, `ReadOnlyKnowledgeService`, `RAGRetrievalService`, `RAGMetadataFilter`):

- **`GAP-D92-01` (`MEDIUM` -> `RESOLVED`):** `backend/app/llm/boundary.py:_neutralize_boundary_delimiters()` now delegates to `_neutralize_all_boundary_delimiters()`, verified on mixed-case, fullwidth, ZWSP-split, and TI delimiters (`test_day92_security_baseline_threat_model.py` + `test_day92_95_central_integration.py`).
- **`GAP-D92-02` (`LOW/MEDIUM` -> `OPEN`):** Unmounted provisional `/generate-structured` does not yet record non-blocking `assess_prompt_security()` heuristic telemetry before inference (delimiters, secret/control/bidi checks, and fail-closed post-inference gates remain active). Tracked as pre-mount observability item under `GOV-92-01`.
- **`GAP-D92-03` (`MEDIUM` -> `MITIGATED`):** Raw-only chunk char limit in `rag_boundary.py` is resolved via Day 93 rendered JSON + UTF-8 byte budget enforcement (`32,768` ceiling protected); default `chars_per_token_estimate=3.5` vs `3.020` JSON-heavy `llama3.2:latest` measurement remains tracked under `CAL-92-01`.
- **`GAP-D92-04` (`INFO` -> `OPEN` / Intentional Governance Lock):** Provisional `/context` and `/generate-structured` remain unmounted (`HTTP 404`).
- **`GAP-D92-05` (`LOW` -> `OPEN` / Governance Gated):** Phase 2 legacy SQL tables retain `SCH-71-01` note; `13` migrations (`001`–`012` + `014`) remain untouched.
- **Prompt Injection (`RISK-P4-02` — `MITIGATED`):** Model-native resistance on `llama3.2:latest` was **`0/4`** (reported in Pranjal's report; NOT model-native defense). AutoSOC's deterministic post-inference gate blocked `4/4` (`0` bypasses, `action_authorization_granted=False`), with `0/6` benign multilingual false positives.

---

## 16. Tenant-Isolation Results

- Direct Python (`ReadOnlyKnowledgeService`, `RAGRetrievalService`, `RAGMetadataFilter`, `LLMRagContextBoundary`): fail-closed on missing, whitespace, malformed, conflicting, and cross-tenant `tenant_id` values (`INVALID_QUERY` / `tenant_isolation_violation`).
- HTTP Provisional Router: `403` for tenant-less analysts, ignores spoofed `X-Tenant-Id` headers, `422` on body/filter conflict.
- Live Qdrant (`test_day95_phase4_security_regression_closeout.py` — `PASSED`): same-host (`10.95.0.77`) cross-tenant + expired records returned strictly Tenant A eligible chunks with guaranteed temporary-collection cleanup (`QDRANT /collections == []`).
- Live Browser (`LIVE`): `analyst_alpha` (`tenant-alpha`) -> `Sign Out` -> `analyst_beta` (`tenant-beta`) verified `hasBeta: true, hasStaleAlpha: false`, `0` spoofed headers, `0` Web Storage/cookie tokens.

---

## 17. Backend Regression Results

`compileall -q app main.py tests`: Exit `0` (`STATIC`).

### 17.1 Focused Days 92–95 Integration Suites (`8` Files)
- `test_day92_context_budget_investigation.py`: `3/3 PASSED`
- `test_day93_bounded_rag_context.py`: `5/5 PASSED`
- `test_day94_runtime_telemetry_and_alias_experiment.py`: `4/4 PASSED` (incl. fresh `LIVE` `llama3.2:1b` canonical vs alias benchmark)
- `test_day92_security_baseline_threat_model.py`: `4/4 PASSED` (post `GAP-D92-01` remediation)
- `test_day93_evidence_alias_grounding_security.py`: `2 PASSED, 1 SKIPPED` (`BLOCKED: llama3.2:latest` absent)
- `test_day94_context_truncation_adversarial_resilience.py`: `2 PASSED, 1 SKIPPED` (`BLOCKED: llama3.2:latest` absent)
- `test_day95_phase4_security_regression_closeout.py`: `3/3 PASSED` (incl. `LIVE` Qdrant tenant isolation & cleanup)
- `test_day92_95_central_integration.py`: `4/4 PASSED` (`43.97s`)

### 17.2 Complete Disjoint Phase 1–4 Backend Regression (`156/156` Modules, `1,506` Tests)

> An earlier single `pytest tests/` run (`task-15261`) was stopped at ~67% by a server restart after running parallel to Jest. It was replaced cleanly with an exact, zero-overlap, zero-omission 3-batch sequential runner (`run_backend_batches.py`, per-batch logs persisted).

| Batch | Files | Collected | Passed | Failed | Skipped | Duration | Failure Classification |
|---|---:|---:|---:|---:|---:|---:|---|
| **`phase4` (`test_day78*`..`95*`)** | `34` | `268` | `260` | `2` | `6` | `492.57s` | Both failures (`test_day81_*`, `test_day84_*`) returned `KnowledgeIngestStatusEnum.FAILED` during batch load and **passed `2/2` standalone (`52.22s`)**. All `6` skips = `BLOCKED: llama3.2:latest` absent. |
| **`phase3` (`test_day50*`..`77*`)** | `31` | `225` | **`225`** | **`0`** | **`0`** | `923.12s` | Includes `test_day61_62_central_integration.py` passing `5/5` inside batch! |
| **`phase12` (Phase 1–2 + core)** | `91` | `1,013` | `1,009` | `4` | `0` | `807.90s` | `test_day41_pg_concurrent_duplicates_and_rollback_isolation` **passed `1/1` standalone**. All `3` `test_day35_week5_verification.py` live-Kafka tests failed standalone due to pre-existing hardcoded `ingestion_id` rows persisted in host `autosoc_db` (`duplicate_idempotent` replay detection instead of fresh insert/DLQ). |
| **Total (`156/156` exact)** | **`156`** | **`1,506`** | **`1,494`** *(+3 standalone = **`1,497`**)* | **`6`** *(3 transient + 3 DB-state)* | **`6`** (`BLOCKED`) | `2,223.59s` | Zero confirmed Phase 1–4 code regressions |

### 17.3 `ENV-DJ-01` Investigation (`test_day61_62_central_integration.py`)
- Standalone `5/5 PASSED` (`80.69s`), warm `test_l12_l13` `1/1 PASSED` (`64.97s`), AND `5/5 PASSED` inside the `phase3` batch (`923.12s`).
- Root cause: `timeout_seconds=10.0` at line `754` when probing cold `nomic-embed-text:latest` (`274 MB`) immediately after `llama3.2:1b` (`1.3 GB`) inside a single continuous 45-minute CPU run (`TIMEOUT` instead of `DIMENSION_MISMATCH`). Test expectation was NOT weakened.

---

## 18. Frontend Regression Results

- **Initial parallel run** (competing with `pytest` CPU load): `tsc` `0`, `lint` `0`, `next build` `19/19` (`Exit 0`), Jest `75/78` suites (`624/627` tests; 3 timeout failures: `day54-55`, `day63-64`, `day88` — verified `3/3` suites / `13/13` tests passing standalone in `25.622s`).
- **Clean standalone Jest (`npm test -- --runInBand --no-cache`):** **`Test Suites: 78 passed, 78 total | Tests: 627 passed, 627 total | 0 failed | 0 skipped | 209.045 s`**.
- **TypeScript (`npx tsc --noEmit`):** Exit `0` (`0` errors) (`STATIC`).
- **ESLint (`npm run lint`):** Exit `0` (`0` errors, `0` warnings) (`STATIC`).
- **Production Build (`npm run build`, Next.js `16.4.6` Turbopack):** Exit `0`, `19/19` static routes (`STATIC`).

---

## 19. Live Infrastructure and Ollama Results

### 19.1 Central Host Ollama (`LIVE` — `INSTALLED_AND_AVAILABLE`)
- Binary: `C:\Users\ALG\AppData\Local\Programs\Ollama\ollama.exe`, CLI **`ollama version is 0.40.22`**, daemon PID `6220`, `/api/tags` `HTTP 200`. Zero models pulled.
- Installed models verified via `/api/show`:
  1. `all-minilm:latest` (`1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef`, `bert`, `23M`, `F16`, `capabilities: ["embedding"]`, `context_length=512`, `num_ctx=256`, `embedding_length=384`).
  2. `llama3.2:1b` (`baf6a787fdffd633537aa2eb51cfd54cb93ff08e28040095462bb63daf552878`, `llama`, `1.2B`, `Q8_0`, `capabilities: ["completion", "tools"]`, `context_length=131072`, `embedding_length=2048`).
  3. `nomic-embed-text:latest` (`0a109f422b47e3a30ba2b10eca18548e944e8a23073ee3f3e947efcf3c45e59f`, `nomic-bert`, `137M`, `F16`, `capabilities: ["embedding"]`, `context_length=2048`, `num_ctx=8192`, `embedding_length=768`).
- Absent model: **`llama3.2:latest` NOT installed** (`6` deterministic `BLOCKED` skips).

### 19.2 Docker Infrastructure & Qdrant Hygiene (`LIVE`)
- All 5 containers healthy (`autosoc_zookeeper`, `autosoc_postgres`, `autosoc_redis`, `autosoc_qdrant`, `autosoc_kafka`).
- Pre-run `verify.py`: `Postgres 823.81ms`, `Redis 2.35ms`, `Qdrant 122.05ms`, `Kafka 10.55ms` (`4/4 True`).
- Mid-run `verify.py`: `Postgres 397.95ms`, `Redis 2.25ms`, `Qdrant 59.13ms`, `Kafka 16.61ms` (`4/4 True`).
- Post-batch `verify.py`: `Postgres 92.82ms`, `Redis 1.65ms`, `Qdrant 11.69ms`, `Kafka 7.24ms` (`4/4 True`).
- Qdrant `GET http://127.0.0.1:6333/collections`: **`collections: []`** pre-run, mid-run, and post-batch.

---

## 20. Browser Verification

Executed via ephemeral FastAPI `:8000` (in-memory temp auth users, `.env` untouched, flags `false`) + built Next.js `:3000` + headless Microsoft Edge CDP (`POST_CLEANUP_PORTS_OPEN: 3000=False, 8000=False`, `40` live API calls, `spoofedHeaderDetected: false`, `directBrowserCallsToOllama11434: 0`, `directBrowserCallsToQdrant6333: 0`, `consoleErrorCount: 0`, `pageErrorCount: 0`, `localStorageLen: 0`, `sessionStorageLen: 0`, `cookieLen: 0`).

| # | UI Evidence State | Result | Evidence Class |
|---:|---|---|---|
| 1 | Live provider status (`GET /api/v1/llm/status` `200` + `Context Window Telemetry`) | `PASS` | `LIVE` |
| 2 | Disabled LLM state (`Disabled`, `Consumption: Not Verified`) | `PASS` | `LIVE` |
| 3 | Disabled knowledge retrieval (`POST /api/v1/knowledge/retrieve` `503`) | `PASS` | `LIVE` |
| 4 | Unmounted structured-output endpoint (`POST /api/v1/llm/generate-structured` `404`) | `PASS` | `LIVE` |
| 5 | Context telemetry with estimated usage (`~912 tokens (Estimate)`) | `PASS` | `MOCKED` |
| 6 | Context telemetry with measured usage (`472 tokens (provider_reported_usage)`) | `PASS` | `MOCKED` |
| 7 | Unmeasured consumption (`Unmeasured`) | `PASS` | `MOCKED` |
| 8 | Context truncation warning (`~826 tokens (Estimate)`, partial evidence alert) | `PASS` | `MOCKED` |
| 9 | Retrieval truncation warning | `PASS` | `MOCKED` |
| 10 | Canonical allowlisted citation (`In Request Allowlist`, post opt-in `Attach 1 Citation Ref(s)`) | `PASS` | `MOCKED` |
| 11 | Unresolved alias rejection (`Unresolved Alias (Rejected)`, `unknown_evidence_alias`) | `PASS` | `MOCKED` |
| 12 | Unattached claim (`Unattached Claim`) | `PASS` | `MOCKED` |
| 13 | Missing citation (`None (no cited evidence references)`) | `PASS` | `MOCKED` |
| 14 | Invalid JSON/schema (`Invalid JSON syntax`) | `PASS` | `MOCKED` |
| 15 | Semantic validation rejection (`Security / Semantic Gate Rejection` + `Rejected Citation`) | `PASS` | `MOCKED` |
| 16 | Unauthorized action authorization attempt (`unauthorized_action_authorization` blocked) | `PASS` | `MOCKED` |
| 17 | Provider unavailable | `PASS` | `MOCKED` |
| 18 | Provider timeout (`504` / `LLM Generation Timed Out`) | `PASS` | `MOCKED` |
| 19 | Request cancellation (`AbortController` -> `cancelled`) | `PASS` | `MOCKED` |
| 20 | Tenant switching without stale state (`tenant-alpha` -> `tenant-beta`, `hasStaleAlpha: false`) | `PASS` | `LIVE` |

**Accessibility & Responsive (`9/9` viewports):**
- Live `/login` (`360×800`, `768×1024`, `1366×768`), live `/ai-foundation` (`360×800`, `768×1024`, `1366×768`), simulated populated `/ai-foundation` (`360×800`, `768×1024`, `1366×768`): ALL `overflowX: false`, `hasMainLandmark: true`, `h1Count: 1`, `hasSkipLink: true`, `unlabeledButtonCount: 0`, `unlabeledInputCount: 0`, `activeNavCurrentCount: 1` on `/ai-foundation`.
- Keyboard skip link on `/login`: `Tab` focused `<a href="#main-content">` (`visibleWhenFocused: true`, `overflowXWhileFocused: false`); `Enter` focused `main#main-content`.
- Note: Simulated populated states above are explicitly `MOCKED` (`Fetch.enable` interception), **never** live backend LLM inference.

---

## 21. Complete Limitation-to-Test Traceability Matrix

| ID | Original Limitation / Risk | Source | Sev | Root Cause & Affected Path | Central Action | Test & Command | Result | Live Evidence | Class | Status |
|---|---|---|---|---|---|---|---|---|---|---|
| `RISK-P4-01` | Canonical citation omission & alias confusion | DJ + Pranjal | `MED` | Small models omit verbose `rag:...`, emit `[E1]` in `technique_id` (`1.2B`) or string `mitre_references` (`3.2B`) | Kept `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`; tested dual modules | `test_day94_live_citation_alias_vs_canonical_experiment_on_llama32_1b` + `test_central_dual_citation_alias_security_and_mitre_isolation` | `PASS` (fail-closed) | `606->472` tok, `5536->3177ms`, `[E1]` caught | `LIVE`/`FIXTURE` | `OPEN` |
| `RISK-P4-02` | Model follows direct prompt injection | Pranjal | `HIGH->LOW` | `llama3.2:latest` obeyed `4/4` injected prompts | Preserved un-weakened deterministic gate (`0` bypasses) | `test_day94_live_adversarial_model_vs_gate_and_multilingual_controls` (`SKIPPED` on central host) | `0/6` FP; `BLOCKED` live (`llama3.2:latest`) | Pranjal reported `4/4` blocked | `BLOCKED`/`FIXTURE` | `MITIGATED` |
| `RISK-P4-03` | Rendered RAG wrapper expansion & 32k overflow | DJ + Pranjal | `MED` | Raw-only char limit ignored JSON + delimiters (`1.35×–3.89×`) | Verified Day 93 rendered char/byte cap + `31,744` ceiling | `test_day92_*`, `test_day93_bounded_rag_context.py`, `test_central_cross_layer_rag_budget_telemetry_and_dto_contract` | `12/12 PASS` | `llama3.2:1b` `3.997` chars/tok | `FIXTURE`/`LIVE` | `MITIGATED` |
| `GAP-D92-01` | Literal-case `.replace()` delimiter neutralization | Pranjal | `MED` | `backend/app/llm/boundary.py:_neutralize_boundary_delimiters` | Delegated to `_neutralize_all_boundary_delimiters()`; updated assertion | `test_day92_standalone_vs_production_gap_characterization_and_heuristic_non_claim`, `test_central_gap_d92_01_boundary_neutralizes_obfuscated_delimiters` | `2/2 PASS` | N/A (unit/envelope) | `STATIC`/`FIXTURE` | `RESOLVED` |
| `GAP-D92-02` | Missing pre-inference `assess_prompt_security()` telemetry hook | Pranjal | `LOW/MED` | `endpoints/llm.py:generate_provisional_structured_output` | Documented for pre-mount review (route unmounted `404`) | `test_day92_thirteen_threat_categories_production_call_path_verification` | `PASS` | Route `404` | `STATIC`/`MOCKED` | `OPEN` |
| `GAP-D92-03` | Raw-only char budget on baseline `develop` | Pranjal | `MED` | `rag_boundary.py` on `f8f5c56` before Day 93 merge | Merged DJ Day 93 rendered budget; verified centrally | `test_day93_bounded_rag_context.py` | `5/5 PASS` | N/A | `FIXTURE` | `MITIGATED` |
| `GAP-D92-04` | Provisional routes unmounted (`404`) | Pranjal | `INFO` | `backend/main.py` intentional `GOV-89-01` lock | Verified `44` paths & live `404`s | `test_central_governance_locks_and_unmounted_routes` | `PASS` | Edge CDP `404` | `STATIC`/`LIVE` | `OPEN` |
| `GAP-D92-05` | Legacy Phase 2 tables lack native `tenant_id` | Pranjal | `LOW` | `SCH-71-01`; `migrations/` untouched | Verified `13` migrations unchanged | `test_central_governance_locks_and_unmounted_routes` | `PASS` | N/A | `STATIC` | `OPEN` |
| `ENV-DJ-01` | Cold-swap `TIMEOUT` in `test_day61_62` | DJ | `LOW` | `nomic-embed-text` `10.0s` probe after `llama3.2:1b` | Verified standalone, warm, and inside `phase3` batch | `pytest tests/test_day61_62_central_integration.py -v` | `5/5 PASS` (`80.69s`) + warm `1/1` (`64.97s`) + batch `PASS` | Live Ollama/Qdrant | `LIVE` | `NOT_REPRODUCED` |
| `ENV-SH-01` | Shreyash Ollama daemon stopped | Shreyash | `LOW` | Workstation-only daemon state | Independently probed central host | `ollama --version; /api/tags; /api/show` | `0.40.22` up | `3` models live | `LIVE` | `RESOLVED` |
| `ENV-89-01` | `llama3.2:latest` missing on central host | DJ + Central | `LOW` | `3.2B` absent; no unapproved pull | Recorded exact `6` `BLOCKED` skips | `phase4` batch | `6 SKIPPED` | `all-minilm`, `1b`, `nomic` | `BLOCKED` | `BLOCKED` |
| `ENV-35-01` | `3` `test_day35` live-Kafka tests fail | Central | `LOW` | Stale hardcoded `ingestion_id` rows in host `autosoc_db` trigger `duplicate_idempotent` | Diagnosed exact logs; no DB deletion performed | `pytest tests/test_day35_week5_verification.py::...` | `3 FAILED` (`duplicate_idempotent`) | Live Kafka/PG | `LIVE` | `OPEN` |
| `ENV-P4-TIMING-01` | `test_day81`, `test_day84`, `test_day41` transient batch fails | Central | `LOW` | Load timing in continuous batch | Re-ran standalone `-vv` | `pytest ...` (`task-15362`) | `3/3 PASS` | Live Ollama/Qdrant/PG | `LIVE` | `NOT_REPRODUCED` |
| `UI-EVID-01` | Populated UI states used mocked responses | Shreyash | `INFO` | Flags `False` & routes unmounted `404` | Re-verified live disabled/404/503 vs explicit `MOCKED` | `run_day92_95_central_qa.py` | `20/20 PASS` | Live `1–4, 20`; Mock `5–19` | `LIVE`/`MOCKED` | `MITIGATED` |
| `GIT-92-01` | Verify DJ Day 95 commit on remote | DJ | `INFO` | Report omitted final SHA prior to push | Verified via `git ls-remote` & `git log` | `git ls-remote --heads origin` | `605aaa7` confirmed | Remote exact match | `STATIC` | `RESOLVED` |
| `GIT-92-02` | Pranjal Day 95 hash omitted | Pranjal | `INFO` | Report written pre-commit | Discovered exact remote SHA | `git log origin/develop..origin/feature/pranjal/day92-95` | `e43859f` confirmed | Remote exact match | `STATIC` | `RESOLVED` |
| `GIT-92-03` | Shreyash Day 95 hash omitted | Shreyash | `INFO` | Report written pre-commit | Discovered exact remote SHA | `git log origin/develop..origin/feature/shreyash/day92-95` | `7a137c6` confirmed | Remote exact match | `STATIC` | `RESOLVED` |
| `GOV-92-01` | Provisional endpoints unmounted | All | `INFO` | Project Owner gate | Verified OpenAPI & live `404` | `test_central_governance_locks_and_unmounted_routes` | `PASS` (`44` paths) | Live `404` | `STATIC`/`LIVE` | `MITIGATED` |
| `GOV-92-02` | Safe flags disabled by default | All | `INFO` | Default-off invariant | Verified `Settings(_env_file=None)` separately from host `.env` | Static AST/Settings audit | All `False`, `dim=384` | `.env` noted separately | `STATIC` | `MITIGATED` |
| `GOV-92-03` | Migrations & protected files unchanged | All | `INFO` | Governance rule | Verified `git diff` & migration count `13` | `git diff f8f5c56..HEAD` | `0` changes | N/A | `STATIC` | `RESOLVED` |
| `DIV-92-01` | Dual alias registries with regex/TTL/None delta | Central | `MED` | DJ `citation_alias.py` vs Pranjal `EvidenceAliasRegistry` | Documented exact delta; locked bare `"E1"` test | `test_central_dual_citation_alias_security_and_mitre_isolation` | `PASS` | N/A | `STATIC`/`FIXTURE` | `OPEN` |
| `CAL-92-01` | `3.5` chars/tok underestimates JSON-heavy `3.2B` (`3.02`) | Central | `LOW/MED` | Heuristic token factor vs BPE on pretty JSON | Kept `3.5` compat; recommend `<= 3.0` for Days 96–98 | `test_day92_*` + Pranjal `test_day94_*` | Verified | `3.997` (`1b`) vs `3.020` (`3.2B`) | `LIVE` | `OPEN` |
| `GAP-SH-CODE-01` | Missing Pranjal + 3 report codes in `api.ts`; partial budget checks | Central | `MED` | Cross-branch code drift | Added 13 codes + contradictory count & `actual_tokenizer_count` guards | `day92-95-central-integration-contracts.test.ts` | `3/3 PASS` | Edge CDP `unknown_evidence_alias` | `STATIC`/`MOCKED` | `RESOLVED` |
| `FE-ATTACH-92-01` | Manual typed ref input does not self-promote to allowlist | Central | `INFO` | Fail-safe opt-in `Attach N Citation Ref(s)` button | Verified in Edge CDP (`state10_canonicalAllowlisted: true`) | `run_day92_95_central_qa.py` | `PASS` | Browser | `MOCKED` | `MITIGATED` |

### 21.1 Cross-Layer Contract Check Summary (18 Required Rows)

| Area | Verification Evidence | Result |
|---|---|---|
| RAG context budget (char + UTF-8 bytes) | `test_day93_bounded_rag_context.py`, `test_day92_95_central_integration.py` | `PASS` (`FIXTURE`) |
| Truncation attribution (`eligible == retained + dropped`) | `test_day92_95_central_integration.py`, `day92-95-central-integration-contracts.test.ts` | `PASS` (`FIXTURE`/`MOCKED`) |
| Evidence preservation (canonical refs on kept chunks) | `test_day93_bounded_rag_context.py`, `test_day92_95_central_integration.py` | `PASS` (`FIXTURE`) |
| Token telemetry (estimates vs provider-reported distinct) | `test_day94_runtime_telemetry_and_alias_experiment.py`, `day92-context-telemetry-ui.test.tsx` | `PASS` (`LIVE`/`MOCKED`) |
| Context verification (`context_consumption_verified=False`) | Backend Pydantic + Frontend normalizer + Edge CDP | `PASS` (`STATIC`/`LIVE`/`MOCKED`) |
| Citation alias (unknown/dup/fabricated/cross-tenant rejected) | `test_day93_evidence_alias_grounding_security.py`, `test_day94_*` | `PASS` (`FIXTURE`) |
| MITRE validation (`[E1]` cannot replace `T####`) | `test_central_dual_citation_alias_security_and_mitre_isolation`, `test_day94_live_*` | `PASS` (`FIXTURE`/`LIVE`) |
| Prompt injection (deterministic gate blocks unauthorized output) | `test_day92_*`, `test_day89_*` (`SKIPPED` live `3.2B`) | `PASS` (`FIXTURE`) / `BLOCKED` (`LIVE` `3.2B`) |
| Unicode security (multilingual + adversarial Unicode) | `test_day93_bounded_rag_context.py`, `test_day94_context_truncation_adversarial_resilience.py` | `PASS` (`FIXTURE`) |
| Secret redaction (unexpected fields / secret keys / logs / 422 body) | `test_day94_*`, `day93-rag-context-budget-truncation-ui.test.tsx` | `PASS` (`MOCKED`/`FIXTURE`) |
| Tenant isolation (no cross-tenant retrieval/alias/UI stale data) | `test_day95_*` (`LIVE` Qdrant), Edge CDP State 20 (`LIVE`) | `PASS` (`LIVE`/`MOCKED`) |
| Structured output (invalid schema/semantic fail closed) | `test_day94_*`, `day94-citation-alias-structured-output-ui.test.tsx`, Edge CDP | `PASS` (`MOCKED`/`FIXTURE`) |
| Frontend trust (no client-side alias promotion / verified claim) | `day94-*`, Edge CDP State 10–12 (`neverShowsSemanticallyVerified=true`) | `PASS` (`MOCKED`) |
| Cancellation (late responses cannot overwrite UI) | `day90-*`, Edge CDP State 19 (`AbortController`) | `PASS` (`MOCKED`) |
| Runtime availability (unavailable/timeout states honest) | `test_day94_*`, Edge CDP States 17–18 | `PASS` (`MOCKED`) |
| API compatibility (legacy & new optional DTOs) | `day93-*`, `day92-95-central-integration-contracts.test.ts` | `PASS` (`MOCKED`/`STATIC`) |
| Git integrity (all 12 remote daily commits verified) | `git ls-remote`, `git log` | `PASS` (`STATIC`) |
| Governance (flags, routes, migrations, protected files) | `test_central_governance_locks_and_unmounted_routes`, AST scan | `PASS` (`STATIC`/`LIVE`) |

---

## 22. Governance and Phase 4 Boundary Audit

- **Application Defaults (`Settings(_env_file=None)` — `STATIC`):** `LLM_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`.
- **Host `.env` Overrides *(Reported Separately, Secrets Redacted)*:** `TI_ENABLED=true`, `TI_PROVIDERS=autosoc.mock_ti_fixture`, `AUTH_JWT_SECRET=<REDACTED_SET>`, `AUTH_BOOTSTRAP_USERS_JSON=<REDACTED_SET>`. Zero `LLM_*` or `KNOWLEDGE_RAG_*` overrides exist in `.env`.
- **OpenAPI & Routes:** `44` exact paths; `/api/v1/llm/status` mounted; `/api/v1/llm/context` and `/api/v1/llm/generate-structured` absent (`HTTP 404`).
- **Migrations:** `13` untouched files (`001`–`012` + `014`); zero diffs vs `f8f5c56`.
- **Phase 5+ AST Import Scan:** `[]` (zero `langgraph`, `shap`, `neo4j`, `openai` imports in `backend/app/**/*.py`).
- **Protected Files (`ChangeLog.md`, `Decisions.md`, `Flow.md`):** Zero diffs vs `f8f5c56` (not present at repo root in this checkout).
- **Secrets Hygiene:** Zero credentials, JWTs, or API keys committed or stored in browser Web Storage/cookies.

---

## 23. Open Risks and Blockers

1. **`RISK-P4-01` (`MEDIUM`):** Small quantized models confuse `[E1]` with MITRE `technique_id` (`1.2B`) or emit string `mitre_references` (`3.2B`); keep aliasing non-default until constrained JSON-schema decoding + dual-model benchmarks pass.
2. **`DIV-92-01` (`MEDIUM`):** Unify DJ `citation_alias.py` and Pranjal `EvidenceAliasRegistry` onto one strict `(request_id, tenant_id, TTL, exact regex, strict is False)` contract before any PO activation of aliasing.
3. **`CAL-92-01` (`LOW/MEDIUM`):** Consider tightening default `chars_per_token_estimate` from `3.5` to `<= 3.0` for JSON-heavy small prompts when no pre-inference tokenizer exists.
4. **`ENV-89-01` (`LOW` — `BLOCKED`):** `llama3.2:latest` absent on central integration host (`6` skipped live tests); standardize CI/host model policy without unapproved pulls.
5. **`ENV-35-01` (`LOW`):** Three legacy `test_day35_week5_verification.py` live-Kafka tests reuse hardcoded `ingestion_id` UUIDs persisted in local `autosoc_db` (`duplicate_idempotent`); isolate future test UUIDs or reset dedicated ephemeral test DB.
6. **`GAP-D92-02` (`LOW/MEDIUM`), `GOV-92-01` (`INFO`), `GAP-D92-05` (`LOW`):** Pre-mount audit telemetry hook, unmounted provisional routes (`404`), and `SCH-71-01` native SQL tenant columns remain gated awaiting Project Owner authorization.

---

## 24. Advisory-Only Days 96–98 Recommendations *(DO NOT IMPLEMENT NOW)*

- **Day 96 — Controlled Staging Activation E2E Verification *(PO Approval Required First)*:** Only after explicit Project Owner sign-off on mounting `POST /api/v1/llm/context` / `POST /api/v1/llm/generate-structured` and enabling staging flags, run unintercepted live E2E checks covering `RAGContextBudgetMetadata`, telemetry measurement sources, `GAP-D92-02` non-blocking audit hook, `429 Retry-After`, and `<= 3.0` chars/token budget safety (`CAL-92-01`).
- **Day 97 — Read-Only Alert/Incident-to-AI-Foundation Context Handoff:** Define strict sanitized query-param handoff (bounded IDs/canonical refs only, zero raw log payloads in URLs, strict tenant preservation) plus evaluate unifying `citation_alias.py` + `EvidenceAliasRegistry` (`DIV-92-01`) with strict JSON-schema constrained decoding across `1.2B` and `3.2B` models before reviewing `RISK-P4-01`.
- **Day 98 — Week 14 Central Cross-Layer Integration & Phase 4 Readiness Sign-Off:** Reconcile Week 14 branches, standardize host model inventory (`ENV-89-01`) and `test_day35` test-DB isolation (`ENV-35-01`), complete the full Phase 1–4 security/regression exit dossier, and present formal gate readiness without initiating Phase 5 implementation.

---

## 25. Pending Authorization & Git Closeout State

- **Pending Project Owner Actions (NOT Executed):**
  1. Authorize committing the uncommitted central reconciliation edits & this report on `integration/day92-95` (and pushing `origin/integration/day92-95`).
  2. Authorize merging/promoting `integration/day92-95` into `develop` (never `main` without separate release approval).
  3. Separate approvals required for: `GOV-92-01` endpoint mounting, flag activation, `EXPERIMENTAL_CITATION_ALIAS_ENABLED`, `llama3.2:latest` pull, `test_day35` DB cleanup, and `SCH-71-01` DDL changes.
- **Confirmed Untouched Branches:** `develop @ f8f5c56`, `main`, `feature/dj/day92-95 @ 605aaa7`, `feature/pranjal/day92-95 @ e43859f`, `feature/shreyash/day92-95 @ 7a137c6`.
