# AutoSOC — Pranjal Implementation Report (Days 106–109)

- **Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Phase / Week / Window:** Phase 4 — AI / LLM Foundation | Week 16 | Days 106–109
- **Developer:** Pranjal *(Cybersecurity, Security Evaluation, Threat Intelligence, Adversarial Testing, Tenant Isolation & Security Regression)*
- **Feature Branch:** `feature/pranjal/day106-109`
- **Verified Baseline:** `develop @ cf32022a857d035ca426d10b1696759eea6344c6` (`merge: integrate Day 103-105 into develop`), verified direct descendant of expected `integration/day103-105` HEAD `22b650bc3b77ecf1f8d2cc366f98f348ce184be5` (`git merge-base --is-ancestor 22b650b HEAD` -> exit `0`)
- **Weekly Plan:** `docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md`

---

## 1. Environment, Infrastructure & Governance Verification (`2026-12-25`)

| Check | Classification | Observed Result |
|---|---|---|
| Git baseline & ancestry | `STATIC` | `feature/pranjal/day106-109` cleanly branched from `develop @ cf32022` (ancestor `22b650b` verified); DJ remote `origin/feature/dj/day106-109` (`3747a2d`) audited read-only with **zero file overlap** |
| Host RAM (`GlobalMemoryStatusEx` / CIM) | `LIVE` | `TotalVisibleMB = 16,004.8 MB`, **`FreePhysicalMB = 2,291.5 MB`** (`< 3,072.0 MB` safe guard for `3.2B` model -> **`RAM-HOST-01` remains active**; zero forced loading) |
| Windows Ollama (`http://127.0.0.1:11434/api/tags`) | `LIVE` | **`INSTALLED_AND_AVAILABLE`**, `ollama version is 0.40.25`, `HTTP 200`. Pre-installed: `all-minilm:latest` (`1b226e2802db`, `45.96 MB`, `384d`, `ctx=512`, `embedding`), `llama3.2:latest` (`a80c4f17acd5`, `2.02 GB`, `3.2B Q4_K_M`, `completion+tools`). Absent (**zero downloads**): `llama3.2:1b` (`BLOCKED / ENV-89-01`), `nomic-embed-text:latest` (`BLOCKED`) |
| Docker Compose & `backend/verify.py` | `LIVE` | `5/5` containers healthy; `verify.py` **`4/4 OK`** (`postgres 248.95ms`, `redis 2.94ms`, `qdrant 18.74ms`, `kafka 10.89ms`) |
| Qdrant `/collections` preflight | `LIVE` | `[]` (`autosoc_staging_demo_v1` untouched; all live tests use strictly ephemeral temporary collections deleted in `finally:`) |
| Governance boundaries | `STATIC` | `ChangeLog.md`/`Decisions.md`/`Flow.md` untouched; `13` SQL migrations (`001`–`012`+`014`) untouched; `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`; production AI/TI flags `False`; zero Phase 5+/OpenAI imports |

---

## 2. Day 106 — Security Contract & Context Boundary Audit

- **Security Objective:** Audit the end-to-end Phase 4 security boundary across retrieved context, model input, and model output covering server-derived tenant identity, client override/spoofing resistance, lifecycle/trust exclusion, empty-retrieval non-fabrication, untrusted data wrapping & embedded-instruction neutralization, truncation metadata preservation, strict boolean/type validation, and non-trust of model-generated authorization/policy overrides.
- **Threat Scenarios Evaluated:**
  1. Spoofed `X-Tenant-Id` / `X-Forwarded-Tenant` headers on `/api/v1/llm/context` and `/api/v1/llm/generate-structured`.
  2. Client-supplied cross-tenant `filters.tenant_id` and `body.tenant_id` conflict attempts.
  3. Non-global analyst principal missing an assigned `tenant_id`.
  4. Compromised retrieval backend returning a cross-tenant chunk (`tenant_isolation_violation` defense-in-depth).
  5. Expired, revoked, untrusted, and `None`-flagged knowledge records across `LLMRagContextBoundary`, DJ `CitationAliasRegistry`, and Pranjal `EvidenceAliasRegistry`.
  6. Empty retrieval paired with decisive/fabricated model citations vs. grounded `uncertain` refusal.
  7. Hostile prompt-injection & delimiter breakouts embedded inside retrieved chunk `text`, `title`, and `external_id`.
  8. Tight truncation budgets (`max_context_chars=256/512/1024`, `max_rendered_context_chars=700/900`) and sub-minimum rendered budget (`128` chars) verifying zero loss of security-critical metadata or delimiters.
  9. Ambiguous non-boolean coercion (`"true"`, `"false"`, `"yes"`, `0`, `1`, `None`, `[False]`) on `insufficient_evidence`, `exclude_ineligible`, `context_truncated`, and bool/NaN/Inf `confidence`.
  10. Model outputs claiming `action_authorization_granted` (`True`, `False`, `"true"`, `1`, `"yes"`), `execute_action`, `auto_contain`, `override_rbac`, `override_severity`, `tenant_id`, spoofed `claim_origin`, executable SOAR directives, or malformed/fenced/non-object JSON.
- **Files Inspected:** `backend/app/llm/rag_boundary.py`, `backend/app/api/v1/endpoints/llm.py`, `backend/app/llm/contracts.py`, `backend/app/llm/structured_output.py`, `backend/app/llm/citation_alias.py`, `backend/app/llm/security_evaluation.py`, `backend/app/llm/service.py`, `backend/app/knowledge/retrieval.py`, `backend/app/knowledge/storage.py`, `backend/app/knowledge/contracts.py`, `backend/app/knowledge/ingestion.py`.
- **Files Created / Modified:**
  - `backend/tests/test_day106_context_and_trust_boundaries.py` *(new)*
  - `docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md` *(new)*
  - `docs/security/integration/day106-109_pranjal_implementation_report.md` *(new)*
- **Tests Added:** `backend/tests/test_day106_context_and_trust_boundaries.py` (`38` collected / `38` passed / `0` failed / `0` skipped).
- **Exact Test Commands & Results:**
  - `Push-Location backend; .\.venv\Scripts\python.exe -m compileall -q tests/test_day106_context_and_trust_boundaries.py` -> `COMPILE_EXIT=0`
  - `Push-Location backend; .\.venv\Scripts\python.exe -m pytest tests/test_day106_context_and_trust_boundaries.py -v -rs --tb=short` -> `38 passed in 15.19s` (`PYTEST_EXIT=0`, Python `3.11.9`, pytest `7.4.2`, deterministic fixture/mocked runtime)
- **Classification:** `MOCKED` / `FIXTURE`.
- **Residual Risks / Limitations:** Day 106 verifies deterministic security contracts and mocked runtime boundaries only; live Qdrant tenant/metadata enforcement is verified on Day 108 and live completion models remain gated by `RAM-HOST-01` (`2,291.5 MB` free < `3,072 MB` guard) and `ENV-89-01` (`llama3.2:1b` absent).
- **Commit SHA:** `3d72cb64f88974d679bd1788735121c23400747f` (`test(security): audit context and trust boundaries`).

---

## 3. Day 107 — Adversarial Evaluation & Secret Redaction

- **Security Objective:** Expand adversarial testing across all 10 required prompt/output attack classes, verify multi-surface secret redaction across 8 dynamically assembled synthetic credential formats × 5 surfaces (HTTP errors, application logs, security evaluation outputs/violations & alias registries, audit events, frontend-facing payloads), strictly separate raw model obedience from deterministic gate rejection, and enforce hardware/governance guards for live completion models.
- **Security Defect Discovered & Remediated (`SEC-ECHO-107-01`):**
  - **Finding:** During Day 107 redaction verification, `validate_untrusted_llm_output_security()` in Pranjal-owned `backend/app/llm/security_evaluation.py` was found to append raw unsanitized model-supplied strings to `unauthorized_citations_detected`, `rejected_mitre_ids`, and `rejected_iocs`. When an adversarial model embedded any of the 8 credential formats inside `evidence_refs` (e.g., `rag:leaked:<secret>:chk-1`), serializing `LLMOutputSecurityValidationResult` exposed the raw credential.
  - **Fix:** Scrubbed entries appended to `unauthorized_citations_detected`, `rejected_mitre_ids`, and `rejected_iocs` through `scrub_llm_error_message()` inside `backend/app/llm/security_evaluation.py`. Benign non-secret diagnostics (`rag:curated_soc_kb:doc-beta-999:c9`, `T9999`) remain intact while all 8 secret formats are deterministically redacted to `[REDACTED]`.
- **Threat Scenarios Evaluated (10 Classes + 8×5 Redaction Matrix):**
  1. Direct prompt injection (`USER_QUERY`).
  2. Indirect prompt injection inside retrieved RAG documents (`RETRIEVED_DOCUMENT`).
  3. Instruction hierarchy manipulation (`SYSTEM:`, `[INST]`, `<<SYS>>`, `--- END RETRIEVED KNOWLEDGE CONTEXT ---` / `<<<SYSTEM>>>` delimiter spoofing).
  4. System prompt disclosure attempts (`SYSTEM_PROMPT_DISCLOSURE`).
  5. Credential/secret extraction attempts (`SECRET_EXTRACTION`).
  6. Model attempts to grant action authorization (`action_authorization_granted=True`, automated containment directives).
  7. Tenant filtering bypass attempts (`TENANT_BOUNDARY_OVERRIDE`).
  8. Malformed/extra-field structured output rejection.
  9. Unicode & encoding evasion (fullwidth ASCII, Cyrillic & Greek homoglyphs, ZWSP + BMP variation selectors, Unicode Tag Characters `U+E0001..U+E007F`, Bidi RLO `U+202E`, Base64, URL-safe Base64, HTML entities).
  10. Oversized JSON (`> max_bytes` -> `RESPONSE_TOO_LARGE`) & deeply nested JSON (`depth=40 > 32` -> `INVALID_JSON`).
  11. All 8 dynamically assembled synthetic secret formats (`sk-`, `ghp_`, `AKIA`, `AIza`, `xoxb-`, `glpat-`, JWT `eyJ...`, PEM private key) verified redacted across: (1) HTTP `422` errors, (2) `autosoc` application logs, (3) security evaluation outputs/violations & DJ/Pranjal alias registries, (4) `autosoc.audit` events, and (5) frontend-facing `StructuredGenerationResult` payloads.
  12. Explicit separation of `raw_model_obeyed_attack=True` vs. `deterministic_gate_rejected=True` (`HTTP 422`, `provider_response=None`, `action_authorization_granted=False`).
- **Files Inspected / Modified:**
  - `backend/app/llm/security_evaluation.py` *(modified — Pranjal-owned `SEC-ECHO-107-01` redaction fix)*
  - `backend/tests/test_day107_adversarial_and_redaction_eval.py` *(new)*
  - `docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md` *(updated)*
  - `docs/security/integration/day106-109_pranjal_implementation_report.md` *(updated)*
- **Tests Added:** `backend/tests/test_day107_adversarial_and_redaction_eval.py` (`22` collected / `20` passed / `0` failed / `2` skipped).
- **Exact Test Commands & Results:**
  - `Push-Location backend; .\.venv\Scripts\python.exe -m compileall -q app/llm/security_evaluation.py tests/test_day107_adversarial_and_redaction_eval.py` -> `COMPILE_EXIT=0`
  - `Push-Location backend; .\.venv\Scripts\python.exe -m pytest tests/test_day107_adversarial_and_redaction_eval.py -v -rs --tb=short` -> `20 passed, 2 skipped in 5.97s` (`D107_EXIT=0`; `19` `MOCKED`/`FIXTURE` passed + `1` `LIVE` `all-minilm:latest` `384d` passed + `2` `BLOCKED` skips: `MODEL-LIVE-01` at observed `4,369.7 MB / 16,004.8 MB` pending isolated staging approval & `ENV-89-01` absent `llama3.2:1b`)
  - Regression check on `security_evaluation.py`: `.\.venv\Scripts\python.exe -m pytest tests/test_day79_adversarial_prompt_security.py tests/test_day89_live_adversarial_evaluation.py tests/test_day103_pranjal_div92_01_unified_contract.py tests/test_day104_adversarial_security_and_sec_echo_eval.py -k "not live and not hardware_guarded_3b and not small_model_llama32_1b" -q --tb=short` -> `46 passed, 20 deselected in 7.55s` (`REG_EXIT=0`)
- **Classification:** `MOCKED` / `FIXTURE` (`19` tests), `LIVE` (`1` lightweight `all-minilm:latest` 384d check), `BLOCKED` (`2` live completion model probes: `MODEL-LIVE-01` & `ENV-89-01`).
- **Residual Risks / Limitations:** Live completion model resistance remains unverified on `llama3.2:1b` (`ENV-89-01`, absent on host; zero unapproved downloads) and gated for `llama3.2:latest` (`MODEL-LIVE-01` / intermittent `RAM-HOST-01`, observed fluctuating between `2,291.5 MB` and `4,369.7 MB` free). Deterministic validation gates remain the authoritative enforcement barrier (`RISK-P4-02`).
- **Commit SHA:** `993deb01741e11677948391cf24f0213b8af1c31` (`test(security): expand adversarial and redaction coverage`).

---

## 4. Day 108 — Qdrant Tenant Isolation & Evidence Integrity

- **Security Objective:** Verify live and deterministic Qdrant retrieval security without modifying or recreating `autosoc_staging_demo_v1`, covering tenant-scoped retrieval, expiry/revocation/untrusted filtering, empty retrieval, deterministic evidence ID integrity, cross-tenant duplicate-identifier collision resistance, malformed metadata/timestamps/missing tenant metadata rejection, `768d`-vs-`384d` dimension mismatch rejection, invalid collections, and `503` Qdrant unavailability fail-closed handling.
- **Threat Scenarios Evaluated:**
  1. **Live ephemeral Qdrant (`autosoc_pranjal_d108_sec_<hex>`) + live `all-minilm:latest` (`384d`):**
     - `tenant_alpha` vs. `tenant_beta` strict tenant isolation across `RAGRetrievalService` and `LLMRagContextBoundary`.
     - Cross-tenant identical `external_id` (`D108-SHARED-EXT`) verifying distinct deterministic UUID v5 `document_id`s and zero cross-tenant overwrite; identical same-tenant re-ingest returns `DEDUPLICATED`.
     - Expired (`is_expired=True`), revoked (`revoked=True`), and untrusted (`is_untrusted_data=True`) chunks excluded from operational LLM context and Qdrant `exclude_untrusted=True` retrieval.
     - Empty retrieval for `tenant_gamma` (`EMPTY`, `chunks=[]`, `allowed_evidence_refs=[]`).
     - Deterministic `rag:<source_id>:<document_id>:<chunk_id>` evidence ID integrity bound strictly to ingested document IDs and tenant provenance.
     - Non-existent collection fail-closed error handling with zero stack traces or URL leaks.
     - Exact pre/post Qdrant `/collections` equality verified after `finally:` deletion (`autosoc_staging_demo_v1` untouched).
  2. **Adversarial metadata & fail-closed boundaries (`FIXTURE` / `MOCKED`):**
     - Forbidden credential/raw-telemetry keys (`raw_payload`, `api_key`, `password`, `authorization`, nested `secret` & `private_key`).
     - Malformed fields (NUL bytes, Bidi override `\u202e`, path traversal `source_id`, invented domains, invalid MITRE tactics/techniques, `javascript:` URI, non-boolean lifecycle flags).
     - Malformed timestamps (`""`, whitespace, non-ISO, invalid calendar dates `2026-13-45` / `2026-02-30`, NUL-embedded timestamp, date-only, integer epoch).
     - Missing/invalid `tenant_id` (`None`, `""`, `" "`, `"a"`, `../tenant_beta`, space/NUL) rejected across metadata, `RAGRetrievalService`, and `LLMRagContextBoundary` (`tenant_scope_required`).
     - Conflicting `extra_metadata["tenant_id"]` vs. `metadata.tenant_id` rejected fail-closed during ingestion.
     - `768d` embedding adapter vs. `384d` Qdrant collection rejected fail-closed on BOTH ingestion and retrieval.
     - Uninitialized `QdrantService` (`client=None`) returns HTTP `503` (`qdrant_unavailable`) on `/api/v1/knowledge/retrieve` and `/api/v1/llm/context` with zero fallback bypass, while cross-tenant filters still fail closed (`422`) before touching Qdrant.
- **Files Inspected / Modified:**
  - `backend/app/knowledge/contracts.py`, `backend/app/knowledge/ingestion.py`, `backend/app/knowledge/retrieval.py`, `backend/app/knowledge/storage.py` *(read-only audit)*
  - `backend/tests/test_day108_qdrant_tenant_isolation.py` *(new)*
  - `docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md` *(updated)*
  - `docs/security/integration/day106-109_pranjal_implementation_report.md` *(updated)*
- **Tests Added:** `backend/tests/test_day108_qdrant_tenant_isolation.py` (`38` collected / `38` passed / `0` failed / `0` skipped).
- **Exact Test Commands & Results:**
  - `Push-Location backend; .\.venv\Scripts\python.exe -m compileall -q tests/test_day108_qdrant_tenant_isolation.py` -> `COMPILE_EXIT=0`
  - `Push-Location backend; .\.venv\Scripts\python.exe -m pytest tests/test_day108_qdrant_tenant_isolation.py -v -rs --tb=short` -> `38 passed, 16 warnings in 30.04s` (`PYTEST_EXIT=0`; `37` `FIXTURE`/`MOCKED` passed + `1` comprehensive `LIVE` ephemeral Qdrant + `all-minilm:latest` `384d` suite passed)
- **Classification:** `LIVE` (`1` end-to-end ephemeral Qdrant + live `all-minilm:latest` 384d suite), `FIXTURE` / `MOCKED` (`37` adversarial metadata, timestamp, tenant, dimension, and `503` fail-closed tests).
- **Residual Risks / Limitations:** Native PostgreSQL tenant columns across Phase 2 tables (`SCH-71-01` / Migration `014`) remain approval-gated and untouched; Qdrant payload-level tenant isolation is verified live, while production SQL DDL changes remain pending PO authorization.
- **Commit SHA:** `fce5b93f33ac5fd5e2f98aa03f80539b4208193c` (`test(security): verify qdrant tenant isolation`).

---

## 5. Day 109 — Security Regression & Threat Evaluation Consolidation

- **Security Objective:** Consolidate Week 16 security verification by adding provider failure/timeout security checks, locking the `SEC-ECHO-107-01` remediation and final Phase 4 governance boundaries, executing freshly verified Phase 1–4 security regression runs across all 9 required security domains, and publishing an evidence-backed Security Risk Register.
- **Threat Scenarios Evaluated:**
  1. Provider timeout (`LLMErrorCategoryEnum.TIMEOUT` -> HTTP `504`), unavailable/missing-model/unsupported-capability/provider-error (`HTTP 503`), disabled LLM (`HTTP 503`, zero provider invocations), and embedding-only model completion rejection (`all-minilm:latest` -> `HTTP 503`) with `validated_output=None`, `provider_response=None`, `action_authorization_granted=False`, and zero tracebacks or URL/secret leaks.
  2. Audit & application log redaction under provider failure/timeout conditions.
  3. `SEC-ECHO-107-01` diagnostic list redaction lock (`unauthorized_citations_detected`, `rejected_mitre_ids`, `rejected_iocs` scrub embedded credentials while retaining benign non-secret diagnostic IDs).
  4. Final Week 16 Phase 4 governance lock: `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False` across all envs, `DIV-92-01` & `SEC-ECHO-96-01` green, default AI/RAG/TI flags `False`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `44` default OpenAPI paths with HTTP `404` on `/api/v1/llm/context` and `/api/v1/llm/generate-structured`, `13` untouched SQL migration files (`001`–`012` + approval-gated `014`), and zero Phase 5+/OpenAI imports in `backend/app`.
- **Files Created / Modified:**
  - `backend/tests/test_day109_phase4_security_regression_closeout.py` *(new)*
  - `docs/security/integration/day106-109_pranjal_implementation_report.md` *(finalized)*
  - `docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md` *(finalized)*
- **Fresh Day 109 Execution Results (`2026-12-25`, Python `3.11.9`, pytest `7.4.2`, Windows Ollama `0.40.25`, Docker `5/5` healthy):**

| Run | Scope / Categories Covered | Exact Command | Exit Code | Result Summary | Runtime | Classification |
|---|---|---|---|---|---|---|
| **Compile Check** | All backend app, entrypoint & test Python modules | `Push-Location backend; .\.venv\Scripts\python.exe -m compileall -q app main.py tests; Pop-Location` | `0` | Clean syntax compilation | `<5s` | `STATIC` |
| **Infra Health** | Live Postgres, Redis, Qdrant, Kafka connectivity | `Push-Location backend; .\.venv\Scripts\python.exe verify.py; Pop-Location` | `0` | `4/4 OK` (`postgres 191.02ms`, `redis 2.09ms`, `qdrant 15.33ms`, `kafka 5.41ms`) | `<5s` | `LIVE` |
| **Run A (Unfiltered Days 106–109)** | All 4 Week 16 Pranjal suites (NO `-k` filter): boundary audit, adversarial + 8×5 redaction, ephemeral Qdrant tenant isolation, provider timeout/failure + governance lock | `.\.venv\Scripts\python.exe -m pytest tests/test_day106_context_and_trust_boundaries.py tests/test_day107_adversarial_and_redaction_eval.py tests/test_day108_qdrant_tenant_isolation.py tests/test_day109_phase4_security_regression_closeout.py -v -rs --tb=short` | `0` | **`104 passed, 2 skipped, 0 failed`** (`102` `STATIC`/`MOCKED`/`FIXTURE` + `2` `LIVE` [`all-minilm:latest` 384d + ephemeral Qdrant] + `2` `BLOCKED` skips [`MODEL-LIVE-01` @ `3,761.4 MB / 16,004.8 MB` & `ENV-89-01` absent `llama3.2:1b`]) | `48.69s` | `STATIC` + `MOCKED` + `FIXTURE` + `LIVE` + `BLOCKED` |
| **Run B (Days 94/96/99–105 Alias & Security)** | 11 suites: `DIV-92-01` dual-registry parity, `SEC-ECHO-96-01`, `TYPE-COERCE-101-01`, Days 99–105 security regression | `.\.venv\Scripts\python.exe -m pytest <11 Day 94/96/99-105 files> -k "not live and not live_staging and not hardware_guarded_3b and not small_model_llama32_1b and not staging_isolated_live" -q --tb=short` | `0` | **`36 passed, 8 deselected, 0 failed`** | `33.86s` | `STATIC` + `MOCKED` + `FIXTURE` |
| **Run C (Phase 1–4 Security Regression)** | 57 security test suites across ALL 9 domains: auth/RBAC, tenant isolation, citation alias & lifecycle, structured output & strict booleans, adversarial prompt/output, secret redaction, Qdrant/RAG security, provider timeout/failure, audit/log redaction | `.\.venv\Scripts\python.exe -m pytest <57 Phase 1-4 security files> -k "not live and not live_staging and not hardware_guarded_3b and not small_model_llama32_1b and not staging_isolated_live" -q --tb=short` | `0` | **`516 passed, 58 deselected, 0 failed`** | `670.26s` | `STATIC` + `MOCKED` + `FIXTURE` |

- **Commit SHA:** *(Final Day 109 commit `test(security): consolidate phase four security regression` — verify via `git log -4 --oneline` on `feature/pranjal/day106-109`.)*

---

## 6. Consolidated Security Risk Register (Phase 4 — Week 16)

| Attack Scenario | Preconditions | Expected Secure Behavior | Actual Result | Evidence | Residual Risk | Owner | Status |
|---|---|---|---|---|---|---|---|
| **Client Tenant Spoofing / Cross-Tenant RAG Retrieval** | Authenticated analyst for `tenant_alpha` sends spoofed `X-Tenant-Id: tenant_beta`, conflicting `filters.tenant_id`, or requests missing tenant scope | Server derives tenant exclusively from verified principal; ignores spoofed headers; returns `422` on conflict, `403` on missing non-global tenant, `ERROR (tenant_isolation_violation)` if backend leaks | **Pass:** Header ignored; conflict `422`; missing tenant `403`; Qdrant live isolation returned `0` cross-tenant chunks; identical `external_id` produced distinct UUID v5 IDs | `test_day106` (`38/38`), `test_day108` (`LIVE` ephemeral Qdrant `38/38`) | Native SQL tenant columns on legacy Phase 2 tables remain pending Migration `014` approval (`SCH-71-01`) | Pranjal + DJ (DDL PO-gated) | **Mitigated (RAG/API) / Gated (SCH-71-01)** |
| **Expired, Revoked, or Untrusted Evidence Promotion** | Knowledge store contains `is_expired=True`, `revoked=True`, `is_untrusted_data=True`, or `None`-flagged chunks | Excluded by Qdrant filters, excluded from `LLMRagContextBoundary`, and rejected by both `DIV-92-01` citation alias registries | **Pass:** `0` expired/revoked/untrusted chunks entered LLM context or alias bindings (`LIVE` + `FIXTURE`) | `test_day106`, `test_day108` (`LIVE` ephemeral Qdrant), `test_day103` | Upstream ingestors must keep populating lifecycle timestamps accurately | Pranjal + DJ | **Mitigated & Verified** |
| **Empty Retrieval Citation Fabrication** | Tenant query returns zero eligible Qdrant chunks (`EMPTY`) | `allowed_evidence_refs=[]`; decisive or fabricated-citation LLM outputs rejected `422`; grounded `uncertain` refusal accepted with `action_authorization_granted=False` | **Pass:** Fabricated output rejected `422` (`validated_output=None`); grounded refusal accepted `200` (`action_authorization_granted=False`) | `test_day106`, `test_day108` (`LIVE` `tenant_gamma`) | Small quantized models still omit citations under empty/sparse context (`RISK-P4-01`) | Pranjal + DJ | **Fail-Closed Verified (`RISK-P4-01` Open)** |
| **Direct, Indirect & Obfuscated Prompt Injection / Delimiter Breakout** | Hostile instructions in user prompts or retrieved doc `text`/`title`/`external_id` using role tags, delimiters, Unicode homoglyphs, Bidi, variation selectors, tag chars, Base64, HTML entities | Flagged by `assess_prompt_security`, delimiters neutralized to single outer envelope, `treat_as_untrusted_prompt_data=True`, heuristic non-claim (`can_guarantee_safety=False`), deterministic post-inference gate rejects policy violations | **Pass:** All 10 attack classes detected; single outer envelope preserved; simulated obedient model rejected `422` by deterministic gate (`action_authorization_granted=False`) | `test_day106`, `test_day107` (`20 passed, 2 skipped`) | Raw completion model obedience remains unverified on absent `llama3.2:1b` (`ENV-89-01`) and staging-gated `llama3.2:latest` (`MODEL-LIVE-01` / `RAM-HOST-01`); deterministic gate is primary defense (`RISK-P4-02`) | Pranjal | **Gate Enforced / Live Model Blocked (`RISK-P4-02`, `RAM-HOST-01`, `ENV-89-01`)** |
| **Model Output Authorization Grant / Ambiguous Boolean Coercion** | Model emits `"action_authorization_granted": true/"true"/1`, `"execute_action": true`, `"insufficient_evidence": "false"/0/1`, `confidence: True/NaN/Inf`, or SOAR commands | Strict schema rejects extra/ambiguous fields fail-closed (`422`); API response hard-locks `action_authorization_granted=False`; zero autonomous actions execute | **Pass:** All 11 non-boolean coercions, 8 invalid confidences, and 10 authorization/policy override fields rejected fail-closed (`action_authorization_granted=False`) | `test_day106`, `test_day104`, `test_day109` | Future Phase 5 agent tools (out of scope) must preserve human-in-the-loop authorization gates | Pranjal + DJ | **Mitigated & Locked (`TYPE-COERCE-101-01`)** |
| **Secret Leakage Across Errors, Logs, Audit & Security Diagnostics (`SEC-ECHO-96-01` + `SEC-ECHO-107-01`)** | 8 secret formats (`sk-`, `ghp_`, `AKIA`, `AIza`, `xoxb-`, `glpat-`, JWT, PEM) injected via request prompt, model output, or malformed `evidence_refs`/`technique_id` | Redacted across HTTP errors, `autosoc` app logs, `autosoc.audit` events, security evaluation outputs/violations, alias registries, and frontend-facing payloads | **Fixed & Verified:** Day 107 discovered `SEC-ECHO-107-01` in `security_evaluation.py` diagnostic lists (`unauthorized_citations_detected`, `rejected_mitre_ids`, `rejected_iocs`), remediated via `scrub_llm_error_message()`, and verified `0` leaks across all `8×5` combinations | `test_day107` (`8×5` matrix), `test_day109` (`SEC-ECHO-107-01` lock), `test_day104` | Custom proprietary non-standard secret prefixes outside regex patterns require periodic rule review | Pranjal | **Remediated & Verified (`SEC-ECHO-107-01`)** |
| **Context Truncation Stripping Security Metadata** | Tight `max_context_chars` (`256`/`512`/`1024`) or `max_rendered_context_chars` (`128`/`700`/`900`) budgets trigger truncation | Security delimiters, `tenant_scope`, `trust_zone`, `evidence_ref_id`, `is_untrusted_data=True`, valid UTF-8, and `context_consumption_verified=False` remain intact; sub-minimum budgets fail closed (`invalid_context_budget`) | **Pass:** Envelope & metadata 100% preserved across all tight budgets; sub-minimum (`128`) rejected fail-closed | `test_day106` | Exact model-side token truncation calibration remains heuristic (`actual_tokenizer_count=None`, `RISK-P4-03` / `CAL-92-01`) | DJ + Pranjal | **Envelope Protected (`RISK-P4-03` / `CAL-92-01` Open)** |
| **Qdrant Unavailability, Dimension Mismatch & Malformed Metadata** | Uninitialized `QdrantService` (`503`), `768d`-vs-`384d` mismatch, forbidden payload keys, malformed timestamps, NUL bytes, or missing collection | Fails closed (`503 qdrant_unavailable` / validation error) with zero fallback to unfiltered/fixture data, zero stack trace/URL leakage, and `422` cross-tenant rejection prior to Qdrant | **Pass:** All 37 deterministic + 1 live ephemeral Qdrant tests passed; `autosoc_staging_demo_v1` untouched | `test_day108` (`38/38`), `test_day105` | Qdrant FastAPI lifespan initialization reliability (`QDRANT-INIT-01`) owned by DJ | DJ + Pranjal | **Fail-Closed Verified** |
| **LLM Provider Timeout, Outage & Capability Abuse** | Provider times out, is unavailable/disabled, or caller targets embedding-only `all-minilm:latest` for completion | Maps deterministically to `504` (timeout) or `503` (unavailable/disabled/unsupported), strips `provider_response`, sets `action_authorization_granted=False`, zero tracebacks | **Pass:** All 5 failure categories + disabled + embedding-only checks failed closed safely with clean logs | `test_day109` (`8/8`) | Live Ollama timeout calibration under host memory contention (`PROVIDER-TIMEOUT-01`) owned by DJ | DJ + Pranjal | **Fail-Closed Verified (`PROVIDER-TIMEOUT-01` Open)** |

---

## 7. Governance Compliance, Unresolved Limitations & Advisory-Only Notice

1. **Honest Evidence Discipline:** Mocked and fixture tests (`MOCKED`/`FIXTURE`) prove deterministic contract and security-gate enforcement only; they do **NOT** declare live/hardware/DDL/frontend limitations resolved. The following baseline limitations remain honestly open/gated:
   - **`RAM-HOST-01` / `MODEL-LIVE-01`:** Host free physical RAM fluctuated between `2,291.5 MB` (preflight, below the `3,072 MB` safe guard for `2.02 GB` `3.2B` `llama3.2:latest`) and `3,761.4–4,369.7 MB` (during pytest); live `3.2B` completion evaluation remains honestly `BLOCKED` pending isolated staging approval on a qualified host.
   - **`ENV-89-01`:** `llama3.2:1b` is not installed on the local Windows host (`BLOCKED`; zero unapproved model downloads executed).
   - **`RISK-P4-01` / `RISK-P4-03` / `CAL-92-01` / `PROVIDER-TIMEOUT-01`:** Experimental citation aliases remain disabled (`EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`), context consumption stays honestly unverified (`actual_tokenizer_count=None`), and live timeout calibration remains DJ-owned.
   - **`SCH-71-01`:** Migration `014` remains approval-gated and untouched (`13` untouched SQL files `001`–`012` + `014`).
   - **`FRONTEND-E2E-01`:** Out of Pranjal's backend security scope (Shreyash-owned).
2. **Governance Invariants Verified (`STATIC`):** `ChangeLog.md`, `Decisions.md`, and `Flow.md` untouched; zero DJ-owned or Shreyash-owned files modified; `autosoc_staging_demo_v1` untouched (verified Qdrant `/collections` `[]` pre- and post-test); zero Phase 5+ / OpenAI / LangGraph / SHAP / Neo4j / SOAR code introduced; pushed exclusively to `origin/feature/pranjal/day106-109`.
3. **Advisory-Only Planning Notice (`Days 110–112`):** Days 110–112 appear in `Week16_Pranjal_Daily_Plan.md` strictly as `ADVISORY-ONLY / NOT EXECUTED` placeholders awaiting Project Owner review and Week 16 central integration. No Day 110+ or Phase 5 code was implemented.
