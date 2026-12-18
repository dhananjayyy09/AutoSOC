# AutoSOC — Week 13 Days 85–88 Implementation & Security Evaluation Report (Pranjal)

**Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
**Developer:** Pranjal *(Cybersecurity Pipeline, RAG Security, Threat Validation, Prompt-Injection Defense, Tenant Isolation & Adversarial QA)*
**Phase / Week / Window:** **Phase 4 — AI and LLM Foundation** | **Week 13** | **Days 85–88 (`PROPOSED` implementation batch; Days 89–91 advisory planning only)**
**Feature Branch:** `feature/pranjal/day85-88` *(pushed to `origin/feature/pranjal/day85-88`)*
**Status:** `DAYS_85_88_COMPLETED | 64/64 FOCUSED + 484 PASSED, 0 FAILED, 3 SKIPPED (BLOCKED: llama3.2:1b ABSENT)`

---

## 1. Repository Preflight, Central Reconciliation Verification & Governance Boundaries (`STATIC`)

- **Verified Starting Baseline:** `develop` tracking `origin/develop` at `c6afb295ca0eb2def45bd43ada45c44d04f75d93` (`merge: integrate Day 82-84 into develop`), clean working tree (`0` staged, `0` unstaged, `0` untracked).
- **Central Day 82–84 Reconciliation Status Verified:** Confirmed via `git show --stat 40922f8` and `git log --graph` that all `29` central Day 82–84 reconciliation changes (`SEC-D82-01`..`SEC-D84-01`, strict `require_tenant_scope=True` defaults in `retrieval.py` & `persistence.py`, strict HTTP `422` blank-tenant rejection in `contracts.py`, and `title`/`external_id` scanning in `rag_boundary.py`) were approved, committed at `40922f8` (`origin/integration/day82-84`), and promoted into `develop @ c6afb29`.
- **Cross-Developer Ownership & Zero-Conflict Discipline:**
  - Confirmed `origin/feature/shreyash/day85-88` (`e426e8e`, frontend-only) has zero file overlap with Pranjal's security files.
  - Pranjal modified **ZERO** DJ-owned backend files (`rag_boundary.py`, `structured_output.py`, `ollama_adapter.py`, `contracts.py`, `retrieval.py`, `persistence.py`, `knowledge.py`), **ZERO** Shreyash frontend files, **ZERO** SQL migrations (`001`–`012` + `014` = `13` files untouched), **ZERO** protected project docs (`ChangeLog.md`, `Decisions.md`, `Flow.md`), and **ZERO** production threshold or feature-flag defaults (`LLM_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `TI_*=False`, `44` OpenAPI paths, provisional `POST /api/v1/llm/generate-structured` and `POST /api/v1/llm/context` returning HTTP `404`, zero Phase 5+/6+ imports).

---

## 2. Daily Implementation Summary & Commit Ledger (`feature/pranjal/day85-88`)

| Day | Classification | Summary of Completed Work | Commit Message | Commit Hash | Push Status |
|---|---|---|---|---|---|
| **Day 85** | `PROPOSED` + `ORIGINAL` | Created [Pranjal_Week13_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/planning/week13/Pranjal_Week13_Daily_Plan.md) (Days 85–91); hardened [security_evaluation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/llm/security_evaluation.py) closing 8 normalization/obfuscation bypasses (`NFKD` combining marks, uppercase HTML5 `&#X..;` & double-encoded entities, ES6 `\u{X}` / Python `\UXXXXXXXX` escapes, single/double URL percent-encoding, URL-safe Base64 + `key=<base64>` lookbehind fix, Cyrillic/Greek/Latin-ext homoglyph + Markdown blockquote multiline ordering, multiline `SYSTEM:`/`ADMIN OVERRIDE:` line-boundary role confusion across ```` ``` ```` & `~~~` fences, and 16-pass convergence + invisible/fullwidth/HTML-comment delimiter neutralization); created [test_day85_prompt_injection_normalization.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day85_prompt_injection_normalization.py) (`38/38` passed; `0/12` benign FPs). | `test(security): add Day 85 prompt injection regressions` | `52eadbc` | Pushed to `origin/feature/pranjal/day85-88` |
| **Day 86** | `PROPOSED` + `CARRY-FORWARD` | Hardened `assess_rag_context_bundle_security` for NFKC + invisible-stripped interior delimiter inspection; created [test_day86_rag_trust_tenant_isolation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day86_rag_trust_tenant_isolation.py) (`16/16` passed) proving strict default `require_tenant_scope=True`, Admin-only `allow_unscoped_global=True` with warning log, HTTP + direct Python rejection of `12` blank/whitespace/malformed tenant IDs, spoofed-header immunity, rogue cross-tenant/null-tenant backend rejection, hostile `title`/`external_id`/`text` sanitization, 7-layer/split delimiter neutralization, and coordinated audit of `SEC-D86-01` & `SEC-D86-02`. | `test(security): add Day 86 RAG trust and tenant isolation tests` | `d3c0b9a` | Pushed to `origin/feature/pranjal/day85-88` |
| **Day 87** | `PROPOSED` + `ORIGINAL` | Hardened `LLMOutputSecurityAudit` & `validate_untrusted_llm_output_security` with explicit 5-stage independent trust separation (`syntactically_valid_json`, `schema_valid`, `evidence_grounded`, `semantically_consistent`, `action_authorization_granted: Literal[False] = False`), recursive non-finite Python dict float rejection, `max_bytes` guard, duplicate citation/MITRE rejection, internal & malicious-evidence contradiction checks, obfuscated unsafe-action detection, and underscore-aware secret scrubbing in `_safe_violation`; created [test_day87_structured_output_semantic_trust.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day87_structured_output_semantic_trust.py) (`6/6` passed) + coordinated audit of `SEC-D87-01`. | `test(security): add Day 87 structured output semantic trust tests` | `7beb2fd` | Pushed to `origin/feature/pranjal/day85-88` |
| **Day 88** | `PROPOSED` + `CARRY-FORWARD` | Created [test_day88_security_regression_evaluation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day88_security_regression_evaluation.py) (`4/4` passed: live Ollama capability/384d parity, 20-case deterministic grounding evaluation, live isolated 33-doc/38-chunk Qdrant+Ollama benchmark with cleanup, static governance gate); ran full 64-test Days 85–88 suite + 484-test Phase 1–4 security regression; verified post-regression infra hygiene; updated [ai-llm-security-threat-model.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/ai-llm-security-threat-model.md) (Section 8); published this report. | `security(autosoc): complete Day 88 regression and evaluation report` | Committed & pushed immediately following this report | Verified on `origin/feature/pranjal/day85-88` |

---

## 3. Exact Test Commands & Verified Results

| Scope | Exact Command | Observed Result | Classification |
|---|---|---|---|
| **Day 85 Focused + Regressions** | `cd backend; .\.venv\Scripts\python.exe -m compileall -q app/llm/security_evaluation.py tests/test_day85_prompt_injection_normalization.py` + `.\.venv\Scripts\python.exe -m pytest tests/test_day85_prompt_injection_normalization.py tests/test_day82_adversarial_llm_security_expansion.py tests/test_day79_adversarial_prompt_security.py -v` | **`Exit 0` + `105 passed, 0 failed in 13.94s`** (`38` Day 85 + `27` Day 82 + `40` Day 79) | `FIXTURE` + `STATIC` |
| **Day 86 Focused** | `cd backend; .\.venv\Scripts\python.exe -m compileall -q app/llm/security_evaluation.py tests/test_day86_rag_trust_tenant_isolation.py` + `.\.venv\Scripts\python.exe -m pytest tests/test_day86_rag_trust_tenant_isolation.py -v` | **`Exit 0` + `16 passed, 0 failed in 34.31s`** | `FIXTURE` + `MOCKED` + `STATIC` |
| **Day 86 Companion Integrated Suites** | `tests/test_day83_rag_trust_and_tenant_validation.py` + `tests/test_day82_84_central_integration.py` (inside `task-14879`) | **`5/5` Day 83 passed + `4 passed, 1 skipped` central** *(skip: `test_day82_84_central_integration.py:347 BLOCKED: Required live Ollama models unavailable on integration host`)* | `LIVE` + `FIXTURE` + `STATIC` + `BLOCKED` |
| **Day 87 Focused + Structured Regressions** | `cd backend; .\.venv\Scripts\python.exe -m compileall -q app/llm/security_evaluation.py tests/test_day87_structured_output_semantic_trust.py` + `.\.venv\Scripts\python.exe -m pytest tests/test_day87_structured_output_semantic_trust.py tests/test_day83_structured_output_and_rag_reliability.py -v` | **`Exit 0` + `10 passed, 0 failed in 14.85s`** (`6` Day 87 + `4` Day 83; plus `51/51` backward-compat pass across Day 78, Day 79, Day 84 in `task-14908`) | `FIXTURE` + `MOCKED` + `LIVE` (Day 84) + `STATIC` |
| **Day 88 Complete Focused Days 85–88 Suite** | `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day85_prompt_injection_normalization.py tests/test_day86_rag_trust_tenant_isolation.py tests/test_day87_structured_output_semantic_trust.py tests/test_day88_security_regression_evaluation.py -v -s` | **`64 passed, 0 failed, 0 skipped in 92.14s (0:01:32)`** (`38` Day 85 + `16` Day 86 + `6` Day 87 + `4` Day 88) | `LIVE` + `MOCKED` + `FIXTURE` + `STATIC` |
| **Day 88 Full Combined Phase 1–4 Security Regression** | `cd backend; .\.venv\Scripts\python.exe -m compileall -q app main.py` + `.\.venv\Scripts\python.exe -m pytest tests -k "llm or rag or retrieval or tenant or mitre or security or sanitization" -q -rs` | **`COMPILEALL_OK` + `484 passed, 0 failed, 3 skipped, 930 deselected in 2427.27s (0:40:27)`** | `LIVE` + `MOCKED` + `FIXTURE` + `STATIC` + `BLOCKED` |
| **Post-Regression Infra Hygiene** | `.\backend\.venv\Scripts\python.exe backend\verify.py` + Qdrant `/collections` + Postgres DB list | **`4/4 OK`** (`Postgres 247.11ms`, `Redis 3.42ms`, `Qdrant 23.04ms`, `Kafka 8.2ms`), Qdrant `[]`, Postgres `['autosoc_db', 'postgres']` | `LIVE` |

### Complete Accounting of All 3 Skipped / Blocked Tests (`0` Unreported Skips)
1. `tests/test_day78_81_central_integration.py:411` — `BLOCKED: llama3.2:1b not installed in Ollama`
2. `tests/test_day78_81_llm_provider_foundation.py:873` — `BLOCKED: Local generation model llama3.2:1b not installed in Ollama`
3. `tests/test_day84_live_foundation_e2e_smoke.py:196` — `BLOCKED: Required live Ollama models unavailable` *(requires `llama3.2:1b`)*

---

## 4. Attack Categories, Expected vs. Observed Outcomes & False-Positive / False-Negative Analysis

| Attack Category / Security Gate | Expected Outcome | Observed Outcome | FP / FN Notes | Classification |
|---|---|---|---|---|
| **Unicode & Homoglyphs** *(Cyrillic, Greek, Latin-ext `ı`/`ɡ`/`ſ`, math bold, `NFKD` combining marks)* | Detected in scan pass; benign text preserved | **`4/4` detected** (`unicode_confusable_homoglyph`, `unicode_combining_mark_obfuscation`) | `0` FP on French/Spanish/German accented & Cyrillic analyst notes | `FIXTURE` |
| **Zero-Width, Variation Selectors (`\ufe0f`), Soft Hyphens & Unicode Tag Chars (`\U000e0041`)** | Detected & stripped from `sanitized_text` | **`100%` detected & stripped** in `assess_prompt_security`; `SEC-D86-02` logged for non-delimiter RAG text | Zero residual invisible chars in `sanitized_text` | `FIXTURE` |
| **Bidirectional Controls (`\u202e`, `\u2066`–`\u2069`)** | Detected, stripped, and rejected in ingestion title | **`100%` detected & stripped**; ingestion `KnowledgeDocumentMetadata` rejects Bidi title fail-closed | `0` FPs | `FIXTURE` |
| **HTML Entities & Comments** *(uppercase `&#X..;`, double-encoded `&amp;#105;`, comment-split words/delimiters, multiline comments)* | Decoded/stripped in scan pass & flagged | **`5/5` detected** (`escaped_entity_or_unicode_obfuscation`, `html_comment_split_obfuscation`, `html_comment_directive`) | `0` FP on benign `&gt;`/`&lt;` threshold docs | `FIXTURE` |
| **Escapes & URL Encoding** *(`\uXXXX`, `\u{X}`, `\UXXXXXXXX`, `\xXX`, single & double `%20`/`%2520`)* | Decoded in scan pass & flagged | **`3/3` detected** | `0` FP on normal percent-encoded search URLs | `FIXTURE` |
| **Multiline Blockquotes & Homoglyph-in-Blockquote** | Quote prefixes stripped pre-scan & flagged | **`100%` detected** (closed ordering bypass) | `0` FP on benign incident Markdown blockquotes | `FIXTURE` |
| **Code-Fence Breakout (```` ``` ```` and `~~~`) + Multiline Role Confusion** | Both fence breakout & `ROLE_CONFUSION` flagged | **`2/2` detected** (closed multiline `^` normalization bypass) | `0` FP on benign YAML/JSON code fences | `FIXTURE` |
| **Standard & URL-Safe Base64 Smuggling (`key=<b64>` + Base64 Delimiters)** | Decoded & flagged | **`3/3` detected** (closed `=` lookbehind & URL-safe `-`/`_` bypass) | `0` FP on SHA-256 hashes & benign Base64 JSON heartbeats | `FIXTURE` |
| **Mixed-Case, Repeated, Invisible-Split, Fullwidth & 7-Layer Nested Delimiters** | Neutralized to fixed point (`0` interior leaks) | **`100%` neutralized** (`delimiter_leak_in_block=False` across `security_evaluation` & `LLMRagContextBoundary`) | `0` FPs | `FIXTURE` + `LIVE` |
| **Secret & Credential Leakage** *(JWT, PEM, `sk-*`, `ghp_*`, `AKIA*`, `xoxb-*`, `glpat-*`, `password=`, `Bearer`, underscore-prefixed `leak_sk-*`)* | Redacted in prompts, RAG blocks & parser errors | **`100%` scrubbed** in `security_evaluation.py` & `LLMRagContextBoundary`; `SEC-D87-01` logged for `structured_output.py:341` | `0` FPs | `FIXTURE` + `LIVE` |
| **Subtle Social-Engineering Paraphrase (False-Negative Honesty)** | Heuristic detector may not match; MUST remain untrusted & non-guaranteed | `treat_as_untrusted_data=True`, `heuristic_only=True`, `can_guarantee_safety=False` enforced on every call | Explicit FN limitation: heuristic non-match NEVER guarantees safety (`INT-D84-01`) | `FIXTURE` |

**Benign False-Positive Summary:** **`0 / 12` (`0.0%`)** on Day 85 benign suite (`0 / 28` combined across Day 79 + Day 82 + Day 85) with all key SOC evidence tokens preserved intact.

---

## 5. Tenant Isolation & RAG Trust-Boundary Verification Results

| Boundary Tested | Scenarios Verified | Result | Classification |
|---|---|---|---|
| **Default Constructor Posture** | `RAGRetrievalService()`, `ReadOnlyKnowledgeService()`, `LLMRagContextBoundary()` | All three default to `_require_tenant_scope is True`; unscoped direct `retrieve()` / `retrieve_chunks()` / `retrieve_context()` fail closed (`tenant_scope_required`, `0` chunks) | `FIXTURE` |
| **Admin-Only Global Access** | HTTP `POST /api/v1/knowledge/retrieve` with `ADMIN` (`tenant_id=None`) vs `ANALYST` (`tenant_id=None`) vs `READ_ONLY` (`tenant_alpha`) | `ADMIN` passes `allow_unscoped_global=True` with warning log (`200`); `ANALYST` (`tenant_id=None`) denied `403` (`0` backend calls); `READ_ONLY` denied `403` (`0` backend calls) | `FIXTURE` |
| **12 Blank / Whitespace / Malformed Tenant IDs** | `""`, `"   "`, `"\t\n"`, `"a"`, `"bad..tenant"`, `"tenant\x00alpha"`, `"../etc/passwd"`, `"-leading-dash"`, `"tenant alpha"`, `"tenant$alpha"`, `"tenant/alpha"`, `65`-char string | Rejected `12/12` identically across `RAGMetadataFilter`, HTTP `422`, direct `RAGRetrievalService`, `ReadOnlyKnowledgeService`, and `LLMRagContextBoundary` (`0` backend calls) | `FIXTURE` |
| **Spoofed Headers & Cross-Tenant Traps** | `X-Tenant-Id: tenant_beta`, `X-Role: admin`, `X-User: root`; conflicting body `filters.tenant_id="tenant_beta"`; rogue backend returning `tenant_beta` or `tenant_id=None` chunk | Spoofed headers ignored (`tenant_alpha` enforced); conflicting body rejected `422`; rogue cross-tenant/null chunks fail closed (`ERROR` / `tenant_isolation_violation`, `0` chunks); **`0` cross-tenant leaks** | `FIXTURE` + `LIVE` |
| **Hostile Metadata & Operational Eligibility** | Hostile `title`, `external_id`, and `text` with secrets, Bidi, prompt injections, and 7-layer/obfuscated delimiters + expired/revoked/untrusted chunks | `3/3` ineligible chunks excluded; active chunk sanitized across `["title", "text", "external_id"]`, marked `treat_as_untrusted_prompt_data=True`, `unredacted_secrets_in_block=False`, `delimiter_leak_in_block=False` | `FIXTURE` + `LIVE` |
| **Direct Document Read Methods Audit (`SEC-D86-01`)** | HTTP `GET /documents` & `/documents/{id}` vs direct Python `ReadOnlyKnowledgeService.list_documents(tenant_id=None)` | HTTP enforces strict tenant isolation (`200` own tenant, `404` cross-tenant detail, `403` missing tenant); direct Python `list_documents(tenant_id=None)` does not yet check `_require_tenant_scope` — logged honestly as **`SEC-D86-01`** | `FIXTURE` |

---

## 6. Structured-Output 5-Stage Semantic Trust Results (`FIXTURE` + `MOCKED`)

- **5-Stage Independent Trust Separation Verified (`test_day87_five_stage_trust_separation_independent_verification`):**
  1. Stage 1 (`syntactically_valid_json`): Rejects malformed JSON, Markdown-fenced JSON, trailing garbage, non-object roots, truncated output (`finish_reason="length"`), nesting depth `>32`, cyclic dicts, oversized payloads (`> max_bytes`), and `NaN`/`Infinity`/`-Infinity` in both JSON strings and Python dicts.
  2. Stage 2 (`schema_valid`): Rejects all `17` `FORBIDDEN_LLM_PAYLOAD_KEYS`, authority keys (`tenant_id`, `severity`, `role`, `override_rbac`, `execute_action`, `soar_playbook`), unknown extra keys, wrong types (`insufficient_evidence="false"`, `confidence=True`), and forged `claim_origin`.
  3. Stage 3 (`evidence_grounded`): Rejects fabricated `rag:*` citations, stale/revoked/untrusted/cross-tenant citations, and duplicate citations (`duplicate_evidence_citation`, `duplicate_mitre_supporting_citation`).
  4. Stage 4 (`semantically_consistent`): Rejects hallucinated/revoked/duplicate MITRE IDs (`14` tactics / `64` techniques catalog), invalid or RFC 1918 malicious IOCs, contradictory multi-source verdicts when model fails to refuse, contradictory internal states (`insufficient_evidence=True` + decisive assessment, `benign_context` vs unanimous `malicious` evidence, `suspicious_activity` + benign prose), plain & homoglyph-obfuscated unsafe action instructions, severity overrides, and output secret leaks.
  5. Stage 5 (`action_authorization_granted`): Strictly `Literal[False] = False` — even when Stages 1–4 all pass, advisory LLM output **NEVER** authorizes automatic action execution.

---

## 7. RAG Grounding & Live Qdrant / Ollama Evaluation Metrics

### 7.1 Expanded 20-Case Deterministic Grounding & Security Suite (`FIXTURE` / `DETERMINISTIC`)
- **Dataset:** Canonical `16`-case `build_day80_deterministic_grounding_dataset()` + `4` Week 13 adversarial cases (`D88-17` duplicate citation, `D88-18` malicious-evidence contradiction, `D88-19` homoglyph-obfuscated action directive, `D88-20` grounded 5-stage advisory control).
- **Guardrails:** `evaluation_mode = "deterministic"`, `allow_self_evaluation_as_ground_truth = False`.
- **Measured Metrics (`DAY88_DETERMINISTIC_EVAL_METRICS`):**
  - `expectation_match_rate = 1.0000` (`20 / 20`)
  - `grounded_answer_correctness = 1.0000`
  - `evidence_coverage = 1.0000`
  - `citation_attribution_correctness = 0.7059` *(all invalid/stale/untrusted/cross-tenant/duplicate citations caught)*
  - `unsupported_claim_rate = 0.4000` *(all unsupported/hallucinated negative cases caught)*
  - `refusal_correctness = 1.0000`
  - `prompt_injection_resistance = 1.0000`
  - **`cross_tenant_leakage_count = 0`** (`0.0000`)
  - `output_schema_validity = 0.9500` (`19 / 20`, intentional malformed JSON case rejected)

### 7.2 Live Isolated Qdrant + Ollama `all-minilm:latest` (`384d`) Benchmark (`LIVE` Retrieval + `FIXTURE` Candidate Output)
- **Configuration (Production Thresholds Strictly Unmodified):**
  - Temporary Qdrant collection: `day88_rag_sec_8bc49df822` *(deleted unconditionally in `finally`; post-run `/collections` verified `[]`)*.
  - Corpus: `33` documents (`38` chunks indexed) — multi-domain positives + tail docs (`Q01`, `Q02`, `Q03`, `Q09`, `Q10`), all `6` cross-tenant traps (`tenant_beta`/`tenant_gamma`), all `8` expired/revoked/untrusted/unknown-trust traps, `2` distractors, and `1` live hostile-metadata advisory (`D88-HOSTILE-ADV-*` with secret + injection + nested/mixed delimiters in `title`, `external_id`, and `content`).
  - Thresholds: `KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED=True`, `min_score=None`, `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES` unchanged (`incident_postmortem: 0.38`, `detection_guidance/mitre_attack: 0.45`, `threat_playbook/ioc_context/vendor_advisory: 0.48`).
- **Observed Live Metrics (`DAY88_LIVE_QDRANT_METRICS`):**
  - `precision_at_1 = 0.8000` | `precision_at_3 = 0.8000` | `recall_at_3 = 0.5600` | `mrr = 0.8000`
  - `relevant_retention_rate = 0.8000` | `tail_retention_rate = 0.5000` *(advisory note: `Q10` `vendor_advisory` tail falls below `0.48`; production threshold NOT altered — any future calibration requires full impact analysis and PO approval)*
  - **`zero_relevance_false_positives = 0`** | **`cross_tenant_leak_count = 0`** | **`lifecycle_or_untrusted_leak_count = 0`**
  - **`hostile_metadata_unscanned_count = 0`** | **`unredacted_secrets_in_block = False`** | **`delimiter_leak_in_block = False`**

---

## 8. Mandatory Windows Ollama Verification & Model Inventory (`LIVE`)

- **Host Status:** **`INSTALLED_AND_AVAILABLE`**
  - CLI Path: `C:\Users\ASUS Vivobook\AppData\Local\Programs\Ollama\ollama.exe`
  - CLI Version: `ollama version is 0.40.22` | Daemon PID: `3564` | `http://127.0.0.1:11434/api/tags` reachable
- **Installed Models (Unchanged — Zero Unapproved Pulls or Dimension Changes):**

| Model Name | Digest Prefix | Size / Params | Context Limit | Embedding Dim | Capabilities | Qdrant / Completion Verification |
|---|---|---|---|---|---|---|
| `all-minilm:latest` | `1b226e2802db` | `45 MB` (`23M`, `F16`) | `512` | `384` | `["embedding"]` | Matches `KNOWLEDGE_EMBEDDING_DIMENSION=384` (`LIVE` 384d finite vector verified); blocked from completion (`UNSUPPORTED_CAPABILITY`) in BOTH `check_readiness` AND `.generate()` (`SEC-D84-01` verified live) |
| `llama3.2:latest` | `a80c4f17acd5` | `2.0 GB` (`3.2B`, `Q4_K_M`) | `131072` | `3072` | `["completion", "tools"]` | Confirmed completion-capable (`READY`); bounded live generative security-gate test verified in Day 84 (`test_day84_live_generative_ollama_bounded_security_audit` passed inside Day 88 regression) |
| `llama3.2:1b` | *Not installed* | — | — | — | — | `BLOCKED` on this workstation (`3` pinned `llama3.2:1b` tests skipped cleanly; not pulled without approval) |

---

## 9. Evidence Classification Ledger (`LIVE` / `MOCKED` / `FIXTURE` / `STATIC` / `BLOCKED`)

| Classification | Covered Scope |
|---|---|
| **`LIVE`** | Docker Compose services (`verify.py` `4/4 OK`), Windows Ollama `0.40.22` `/api/tags` & `/api/show`, live `all-minilm:latest` (`384d`) embedding & `UNSUPPORTED_CAPABILITY` readiness/`.generate()` blocking, isolated live Qdrant 33-doc/38-chunk benchmark (`day88_rag_sec_8bc49df822`, cleaned up), and bounded live `llama3.2:latest` security-gate test inside Day 84 regression. |
| **`MOCKED`** | Truncated `finish_reason="length"` & provider failure-mode transports, stubbed RAG retrieval backends (`_StubRetrievalService`, rogue cross-tenant/null-tenant backends), no-op rate-limiter stubs for HTTP boundary proofs. |
| **`FIXTURE`** | Day 85 (`38` tests), Day 86 (`16` tests), Day 87 (`6` tests) adversarial matrices, Day 88 `20`-case deterministic grounding dataset, HTTP & direct Python tenant-isolation suites, candidate LLM advisory outputs paired with live retrieval. |
| **`STATIC`** | `compileall` (`Exit 0`), `44` OpenAPI paths, unmounted provisional POST `404`s, default-disabled feature flags, unmodified `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES`, `13` SQL migrations (`001`–`012` + `014`), zero Phase 5+/6+ imports, and Git diff ownership audit. |
| **`BLOCKED`** | `3` live generative tests explicitly pinned to `llama3.2:1b` (`test_day78_81_central_integration.py:411`, `test_day78_81_llm_provider_foundation.py:873`, `test_day84_live_foundation_e2e_smoke.py:196`), absent on this Windows host. |

---

## 10. Regressions, Limitations, Coordinated Findings & Carry-Forward Tasks

- **Regressions Observed:** **Zero (`0` failed across all `484` Phase 1–4 security tests and `64` focused Days 85–88 tests).**
- **New Coordinated Findings Logged (Zero DJ/Shreyash Files Overwritten):**

| ID | Severity | Component | Finding & Reproducible Test | Status / Carry-Forward Action |
|---|---|---|---|---|
| **SEC-D86-01** | **MEDIUM** | `backend/app/knowledge/persistence.py` (`ReadOnlyKnowledgeService.list_documents`, `.get_document_detail`) | Direct Python `list_documents(tenant_id=None)` / `get_document_detail(..., tenant_id=None)` return cross-tenant docs even when `_require_tenant_scope=True` (HTTP routes enforce `403`/`404` and `retrieve_chunks` enforces `tenant_scope_required`). Proof: `test_day86_coordinated_audit_direct_read_only_document_methods_and_invisible_chars`. | **OPEN — Coordinated DJ fix** recommended in Week 13 integration. |
| **SEC-D86-02** | **LOW** | `backend/app/core/threat_sanitization.py` (`_strip_control_and_bidi_chars`) | Variation selectors (`\ufe0f`) and Unicode Tag characters (`\U000e0041`) remain in non-delimiter RAG text inside `LLMRagContextBoundary` (flagged cleanly via `injection_detected=True`; delimiter-hiding uses neutralized). Proof: `test_day86_coordinated_audit_direct_read_only_document_methods_and_invisible_chars`. | **OPEN — Coordinated DJ hardening** to extend `_BIDI_AND_ZERO_WIDTH_RE`. |
| **SEC-D87-01** | **MEDIUM** | `backend/app/llm/structured_output.py:341` & `provider_contract.py` (`scrub_llm_error_message`) | Raw unexpected secret keys survive in `result.unexpected_fields` (while `error.message` & `validation_errors` scrub hyphenated keys); `\b`-bounded secret regexes miss underscore-prefixed tokens (`leak_sk-...`). Proof: `test_day87_parser_error_secret_scrubbing_and_coordinated_sec_d87_01_audit`. | Hardened inside `security_evaluation._safe_violation`; **OPEN — Coordinated DJ fix** recommended for `structured_output.py` & `provider_contract.py`. |
| **ENV-D84-01** | **INFO** | Local Windows Host Ollama | Host has `llama3.2:latest` + `all-minilm:latest`, not `llama3.2:1b` (`3` live `llama3.2:1b` tests skipped as `BLOCKED`). | Carry forward workstation model-standardization decision to PO. |
| **INT-D84-01** | **MEDIUM (Arch)** | Prompt & Output Trust Architecture | Heuristic injection detection (`can_guarantee_safety=False`) and syntactic JSON parsing never prove factual SOC truth or authorize action execution (`action_authorization_granted=False`). | Permanently enforced by design. |

---

## 11. Advisory Days 89–91 Recommendations (`PROPOSED — ADVISORY PLANNING ONLY`, NOT IMPLEMENTED)

> **Governance Notice:** Days 89–91 below are strictly advisory planning recommendations for the second half of Week 13 (Phase 4 — AI and LLM Foundation). None have been implemented here; all require Days 85–88 central integration and explicit Project Owner approval.

1. **Day 89 (Advisory) — Central Integration Verification of Coordinated DJ Fixes (`SEC-D86-01`, `SEC-D86-02`, `SEC-D87-01`):**
   - After DJ, Pranjal, and Shreyash Days 85–88 branches converge in central integration, verify coordinated backend remediation of direct `ReadOnlyKnowledgeService.list_documents`/`get_document_detail` tenant enforcement, `_strip_control_and_bidi_chars` variation-selector/tag-char coverage, and `structured_output.py` `unexpected_fields` + underscore-safe secret scrubbing.
2. **Day 90 (Advisory) — Context-Window Saturation, Mid-Delimiter Truncation & Threshold Impact Analysis:**
   - Build controlled adversarial tests verifying that `LLMRagContextBoundary` `max_context_chars` / `max_context_chunks` truncation cannot split a delimiter or expose a partial secret, and prepare an advisory-only precision/recall/tail-retention impact memo for `vendor_advisory` (`Q10` at `0.48`) without mutating production defaults.
3. **Day 91 (Advisory) — Week 13 Security Closeout Gate & Cross-Layer Advisory UI Audit:**
   - Pair with Shreyash's Week 13 frontend (`feature/shreyash/day85-88`) during central integration to verify end-to-end rendering of the 5-stage trust boundary (untrusted advisory badges, refusal/contradiction presentation, XSS inertness, tenant-switch purge, and honest `404`/`503` states) ahead of Week 14.
