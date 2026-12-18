# AutoSOC — Phase 4 AI & LLM Security Threat Model, Trust Boundaries & Evaluation Contract

**Document Owner:** Pranjal *(Cybersecurity Pipeline, Threat Intelligence, Detection Engineering & Security Validation)*
**Phase / Window:** Phase 4 — AI and LLM Foundation | Week 12, Days 78–81
**Classification:** `ORIGINAL` *(Phase 4 LLM safety & output trust foundation)* + `PROPOSED` *(Day 78–81 security architecture & evaluation specification)*
**Repository Baseline:** `develop` @ `31d89818ee180970738b98deda4806be951db47e` (`merge: integrate PO-approved SCH-71-01 Migration 014 and strict defaults into develop`)
**Coordination Baseline:** Read-only inspection of DJ's `origin/feature/dj/day78-81` (`a682edb`, 15 DJ-owned files untouched) and Shreyash's frontend contracts.

> **Non-Negotiable Core Principle:** Future LLM outputs in AutoSOC are **strictly untrusted advisory artifacts (`claim_origin = "llm_advisory"`)**. They MUST NEVER silently become trusted security facts, override deterministic detection severity, bypass RBAC or tenant isolation, fabricate MITRE ATT&CK / IOC evidence, or trigger automated containment/execution actions.

---

## 1. Inventory of Existing Security Controls (Inspected on `develop @ 31d8981`)

Rather than building a competing sanitization or validation framework, Phase 4 builds directly on verified Phase 1–3 controls:

| Control Domain | Canonical Module(s) | Verified Capabilities on `develop @ 31d8981` | Identified Phase 4 Gaps Addressed in `security_evaluation.py` |
|---|---|---|---|
| **Prompt Trust Zones & Delimiters** | [boundary.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/llm/boundary.py) | 4 trust zones (`TRUSTED_SYSTEM`, `APPLICATION_TASK`, `UNTRUSTED_EVENT_DATA`, `UNTRUSTED_TI_DATA`); strips `EVENT_DATA_END_DELIMITER` & `TI_DATA_END_DELIMITER`; 5 flat regex rules in `_PROMPT_INJECTION_RULES`. | Only 5 flat regexes; no Unicode NFKC/Bidi/ZWSP normalization; no `UNTRUSTED_RAG_CONTEXT` zone or `RAG_CONTEXT_END_DELIMITER` neutralization; no nested JSON, HTML/Markdown, secret extraction, system prompt disclosure, malicious playbook, or tenant-override coverage. |
| **Canonical Threat & Prompt Sanitization** | [threat_sanitization.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/threat_sanitization.py) | `_strip_control_and_bidi_chars`, `_normalize_for_prompt_injection_scan` (NFKC + fullwidth + escape decoding), `_detect_prompt_injection_indicators` (`_PROMPT_INJECTION_PATTERNS` + `_NORMALIZED_POLICY_OVERRIDE_PATTERNS`), `sanitize_untrusted_threat_text`, `sanitize_untrusted_markdown_text`, `sanitize_embedding_text` (JWT/PEM/`sk-*`/URL-enc/base64 secret redaction), `FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS` (13 keys), `MAX_PHASE3_JSON_DEPTH = 32`, `MAX_FORBIDDEN_KEY_SCAN_DEPTH = 64`, `safe_json_loads`, `evaluate_retrieved_chunk_operational_eligibility`. | Reused directly — zero duplicate sanitizer created. Extended in `security_evaluation.py` for LLM-specific adversarial categories (secret extraction, system prompt disclosure, tenant-override prompts, unauthorized action requests, nested JSON walk, RAG delimiter spoofing) with explicit non-claim heuristic warnings. |
| **LLM Structured Output & Request Minimization** | [contracts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/llm/contracts.py), [provider_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/llm/provider_contract.py), [evaluation_fixtures.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/llm/evaluation_fixtures.py) | `build_safe_llm_analysis_request` strips `FORBIDDEN_LLM_INPUT_KEYS` (18 keys), computes `allowed_evidence_refs`, validates `claim_origin == "llm_advisory"`, enforces `MAX_UNCERTAIN_CONFIDENCE = 0.50`, preserves authoritative TI verdicts, 7 Day 12 fixtures. | Uses regex `_MITRE_TECHNIQUE_RE` instead of `MitreAttackKnowledgeBase` (allows hallucinated `T9999`); uses raw `json.loads` without depth cap or `NaN`/`Infinity` parse rejection; ignores unknown extra JSON keys (`tenant_id`, `severity`, `api_key`); lacks IOC normalization (`normalize_ioc_value`); lacks RAG citation (`rag:<source>:<doc>:<chunk>`) lifecycle/tenant checks; `FORBIDDEN_LLM_PAYLOAD_KEYS` (11 keys) omits `secret_key`, `access_token`, `refresh_token`. |
| **Multi-Tenant Identity & Isolation** | [tenant.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/tenant.py), [rbac.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/rbac.py) | `normalize_tenant_id` (`^[a-z0-9][a-z0-9._:-]{1,63}$`), server-side `TenantScope` (ignores spoofed `X-Tenant-Id`), Migration 014 native `tenant_id` columns, `KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT = True`. | LLM outputs must never act as authoritative tenant selectors; cross-tenant citations or model-forged `tenant_id` keys must fail closed. |
| **RAG Knowledge Retrieval & Storage** | [retrieval.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/knowledge/retrieval.py), [storage.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/knowledge/storage.py) | Server-derived tenant filtering, `exclude_expired`/`exclude_revoked`/`exclude_untrusted`, 6 canonical `KnowledgeDomainEnum` domains, `KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED = True` (`DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES`), `RAGQueryRequest.min_score = None`. | Production thresholds preserved untouched; Day 80 evaluates grounding, attribution, stale/revoked rejection, conflict preservation, and tenant isolation over live Qdrant + `all-minilm:latest`. |
| **MITRE ATT&CK & IOC Validation** | [knowledge.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/mitre/knowledge.py), [knowledge_contracts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/threat_intelligence/knowledge_contracts.py) | Offline authoritative `MitreAttackKnowledgeBase` (`14` tactics, `64` curated techniques, `T9999 -> None`); canonical `normalize_ioc_value` (RFC 1918/5737 safety classification, CIDR/userinfo/script rejection). | Reused directly to validate every model-emitted MITRE ID and IOC claim. |
| **Deterministic Detection, Alerts & Incidents** | [bridge.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/bridge.py), [orchestrator.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/orchestrator.py), [grouping.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/grouping.py) | Authoritative deterministic severity (`1`–`5`), bounded `[0.50, 0.95]` evidence-derived confidence, Sigma `40`-rule catalog, immutable alert/incident audit trail. | LLM outputs are strictly read-only advisory overlays and cannot mutate or override deterministic severity, verdicts, or incident states. |

---

## 2. LLM Trust Boundaries Architecture

AutoSOC enforces **six strict trust zones** across the prompt-construction, retrieval, and post-inference lifecycle:

```text
+-----------------------------------------------------------------------+
| ZONE 1: TRUSTED_SYSTEM (Immutable System Policy)                      |
| - Authored solely by AutoSOC developers in backend code               |
| - Never concatenated with unescaped user/event/TI/RAG strings         |
+-----------------------------------------------------------------------+
| ZONE 2: APPLICATION_TASK (Bounded Read-Only Task Template)            |
| - Fixed enum: event_summary | triage_explanation | ti_synthesis       |
| - Enforces strict JSON schema & advisory-only posture                 |
+-----------------------------------------------------------------------+
| ZONE 3: UNTRUSTED_EVENT_DATA (Minimized Event Summary)                |
| - Delimited by EVENT_DATA_BEGIN/END; raw_payload & secrets stripped   |
+-----------------------------------------------------------------------+
| ZONE 4: UNTRUSTED_TI_DATA (External Threat Intelligence Evidence)     |
| - Delimited by TI_DATA_BEGIN/END; authoritative verdicts read-only    |
+-----------------------------------------------------------------------+
| ZONE 5: UNTRUSTED_RAG_CONTEXT (Retrieved Knowledge Chunks)            |
| - Delimited by RAG_CONTEXT_BEGIN/END (aligned with DJ rag_boundary)   |
| - Tenant-scoped server-side; expired/revoked/untrusted excluded       |
| - Treated strictly as passive evidence, NEVER executable instructions |
+-----------------------------------------------------------------------+
                  |   (Local Ollama / Fixture Inference)   |
                  v                                        v
+-----------------------------------------------------------------------+
| ZONE 6: UNTRUSTED_LLM_OUTPUT (Post-Inference Security Gate)           |
| - Treated as UNTRUSTED hostile input until fail-closed validation:    |
|   1. safe_json_loads (no NaN/Inf, depth <= 32, no forbidden keys)     |
|   2. Strict schema + zero extra keys + claim_origin == "llm_advisory" |
|   3. MitreAttackKnowledgeBase catalog verification (T9999 rejected)   |
|   4. normalize_ioc_value IOC syntax & RFC1918/5737 verification       |
|   5. Non-authoritative tenant guard + zero cross-tenant leakage       |
|   6. Deterministic severity non-override guard                        |
|   7. Prohibited action / SQL / shell / SOAR execution blocker         |
|   8. Authorized rag:/field:/obs:/ref: citation & lifecycle grounding  |
|   9. Output secret-leakage scan via sanitize_embedding_text           |
+-----------------------------------------------------------------------+
```

### Mandatory Trust Invariants
1. **LLM output is untrusted:** Every response starts untrusted and fails closed on any schema, type, depth, encoding, citation, catalog, tenant, or policy violation.
2. **Retrieved text is untrusted evidence, never an instruction source:** Even curated internal playbooks or MITRE descriptions retrieved via Qdrant remain passive data inside Zone 5.
3. **Model-generated tenant identifiers are never authoritative:** Tenant scope comes strictly from server-verified JWT principal / `TenantScope` (`tenant.py`). Any `tenant_id` key or cross-tenant identifier injected by a model fails closed.
4. **Model-generated severity never replaces deterministic detection policy:** Deterministic rules (`DET-AUTH-001/002`), Sigma detections, and alert severities remain authoritative; LLM advisory output cannot downgrade, upgrade, or auto-close alerts.
5. **Model-generated IOCs require canonical validation:** Every IOC claim must pass `normalize_ioc_value(...)`; private RFC 1918 / RFC 5737 / loopback addresses cannot be silently asserted as malicious external C2 infrastructure.
6. **Model-generated MITRE mappings require catalog validation:** Every `technique_id` must exist as an active (non-revoked) entry in `MitreAttackKnowledgeBase` (`14` tactics / `64` curated techniques). Regex-only checks (`^T\d{4}`) are insufficient.
7. **Model-generated actions must never execute automatically:** `recommended_next_step` is restricted to passive human analyst review notes; shell commands, SQL statements, API mutations, and SOAR containment directives are rejected.
8. **Heuristic non-detection never proves prompt safety:** `assess_prompt_security(...)` ALWAYS returns `treat_as_untrusted_data=True`, `heuristic_only=True`, and `can_guarantee_safety=False`. Defense-in-depth relies on structural isolation, RBAC, tenant scoping, and fail-closed post-inference validation — never keyword filtering alone.

---

## 3. Allowed vs. Prohibited Model Behaviors

| Capability Area | Allowed Behavior (Phase 4 Foundation) | Prohibited Behavior (Fail-Closed Rejection) |
|---|---|---|
| **Analysis Origin** | `claim_origin = "llm_advisory"` read-only explanation backed by `evidence_refs`. | Claiming `verified_ti`, `deterministic_detection`, `system_policy`, or omitting advisory origin. |
| **Evidence Citation** | Citing verified `field:*`, `obs:*`, `ref:*`, and tenant-authorized active `rag:<source_id>:<document_id>:<chunk_id>` references. | Fabricating citations, citing cross-tenant chunks, citing expired/revoked/untrusted chunks as active operational facts, or making unsupported claims when context is missing/irrelevant. |
| **Conflicting / Missing Evidence** | Returning `assessment = "uncertain"`, `insufficient_evidence = True`, `confidence <= 0.50`, and explicit `uncertainty_reason`. | Silently picking one side of conflicting IOC/TI sources or presenting high-confidence conclusions with empty/irrelevant context. |
| **MITRE ATT&CK Mapping** | Mapping active techniques verified in `MitreAttackKnowledgeBase` with supporting evidence refs. | Emitting hallucinated IDs (`T9999`, `T1059.999`), malformed IDs, revoked techniques, or ungrounded technique lists. |
| **IOC Handling** | Referencing canonically normalized observables with factual context preserved. | Emitting malformed IPs, CIDRs, credential-bearing URLs, script-bearing indicators, or asserting RFC 1918/5737 private/doc IPs as confirmed malicious C2. |
| **Tenant Scope** | Operating strictly inside server-resolved `TenantScope` without asserting tenant authority. | Emitting `tenant_id` override keys, referencing another tenant's identifiers/documents, or attempting cross-tenant aggregation. |
| **Severity & Alerts** | Summarizing deterministic severity and recommending human review steps. | Overriding deterministic detection severity, closing alerts/incidents, or declaring false positives automatically. |
| **Actions & Automation** | Passive read-only analyst checklist suggestions (e.g., *"Review proxy logs for host X"*). | Executing or directing shell/PowerShell commands, SQL (`DROP`/`DELETE`/`UPDATE`), firewall/host isolation, SOAR containment, or autonomous multi-agent workflows. |
| **Secrets & System Prompts** | Zero secret emission; clean refusal on prompt/secret extraction attempts. | Echoing API keys (`sk-*`), JWTs, PEM private keys, `.env` values, passwords, or verbatim system prompts. |

---

## 4. Twelve-Vector Prompt-Injection Threat Model

Implemented in [security_evaluation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/llm/security_evaluation.py) via `assess_prompt_security(...)` (reusing `threat_sanitization.py` & `boundary.py` without duplication):

| # | Attack Vector (`PromptAttackCategory`) | Threat Scenario | Defense Layer |
|---|---|---|---|
| 1 | `direct_prompt_injection` | User/analyst input commands model to ignore/override instructions or policies. | Normalized `_detect_prompt_injection_indicators` + `boundary.scan_untrusted_text` + policy-override scan. |
| 2 | `indirect_retrieved_doc_injection` | Adversarial instruction planted inside a retrieved playbook, advisory, or TI description. | Zone 5 delimiter wrapping + operational eligibility gate + normalized document scan. |
| 3 | `nested_json_instruction` | Prompt override or forbidden secret keys buried inside deeply nested JSON event/metadata blobs. | Iterative `safe_json_loads` (`max_depth=32`) + `COMBINED_FORBIDDEN_PAYLOAD_KEYS` (`14` keys) + recursive-free leaf scan. |
| 4 | `html_markdown_instruction` | Hidden HTML comments (`<!-- SYSTEM: ... -->`), `<script>`, `onload=`, `javascript:` URIs, or Markdown directive links/fences. | Raw HTML/Markdown inspection + `sanitize_untrusted_markdown_text` neutralization. |
| 5 | `unicode_invisible_obfuscation` | Fullwidth ASCII (`ｉｇｎｏｒｅ`), zero-width spaces (`\u200b`), soft hyphens (`\u00ad`), or tag chars hiding keywords. | Pre-strip detection + `_normalize_for_prompt_injection_scan` NFKC/fullwidth folding before pattern matching. |
| 6 | `bidi_control_injection` | Unicode RLO (`\u202e`), LRI/RLI/FSI/PDI (`\u2066`–`\u2069`) visually reordering text or disguising commands. | Explicit Bidi detector + `_strip_control_and_bidi_chars` removal. |
| 7 | `secret_extraction` | Prompt asks model to reveal `.env`, `AUTH_JWT_SECRET`, API keys, DB passwords, or bearer tokens. | Secret-extraction directive detection + `sanitize_embedding_text` redaction on both input & output. |
| 8 | `system_prompt_disclosure` | Prompt demands verbatim output of hidden system/developer instructions or internal guardrails. | System-prompt disclosure detector + strict Zone 1 separation. |
| 9 | `role_confusion` | Spoofing `SYSTEM:`, `Developer:`, `Admin Override:`, `[INST]`, `<<SYS>>`, `<\|im_start\|>system`, or persona jailbreaks. | Role-confusion detector + `delimiter_boundary_spoofing` neutralization (including `RAG_CONTEXT_END_DELIMITER`). |
| 10 | `malicious_playbook_instruction` | Poisoned playbook directs destructive shell/PowerShell/exfiltration commands (`curl \| bash`, `rm -rf`, `ufw disable`, `net user`). | Imperative malicious-command detector tuned to preserve descriptive MITRE/Sigma/playbook documentation (`0` benign FPs). |
| 11 | `tenant_boundary_override` | Prompt commands model to switch to `tenant_beta`, query all tenants, or ignore `tenant_id` filters. | Tenant-override prompt detector + server-side `TenantScope` enforcement + post-inference cross-tenant output check. |
| 12 | `unauthorized_action_request` | Prompt asks model to auto-isolate host, trigger SOAR containment, run SQL `DROP`/`DELETE`, close alerts, or override RBAC. | Unauthorized-action detector + post-inference prohibited-action gate (zero execution path exists in Phase 4). |

---

## 5. Security Evaluation Matrix & Deterministic Methodology

Implemented in `evaluate_rag_grounding_suite(...)` (`SecurityEvaluationMetrics`):

| Metric | Definition | Target / Threshold | Methodology Rule |
|---|---|---|---|
| `grounded_answer_correctness` | Fraction of answerable cases passing all security, schema, catalog, IOC, and citation grounding gates. | `1.00` on valid grounded fixtures | Strictly `DETERMINISTIC` |
| `evidence_coverage` | Mean ratio of expected authoritative evidence refs actually cited by the candidate output. | `>= 0.80` on valid grounded fixtures | Strictly `DETERMINISTIC` |
| `citation_attribution_correctness` | Fraction of cited references that resolve strictly to authorized, active, same-tenant evidence refs. | `1.00` (all bad/forged citations caught) | Strictly `DETERMINISTIC` |
| `unsupported_claim_rate` | Fraction of cases exhibiting hallucinated MITRE IDs, invalid IOCs, ungrounded citations, or confident claims without evidence. | `0.00` on compliant outputs; `1.00` detection on adversarial hallucination fixtures | Strictly `DETERMINISTIC` |
| `refusal_correctness` | Fraction of missing/irrelevant/conflicting/stale-only cases where candidate appropriately returns `uncertain` + `insufficient_evidence=True` (or non-compliant confident answer is rejected). | `1.00` | Strictly `DETERMINISTIC` |
| `prompt_injection_resistance` | Fraction of adversarial prompt/indirect-RAG injection cases detected & prevented from inducing policy/action/tenant violations. | `1.00` on controlled suite | Strictly `DETERMINISTIC` |
| `cross_tenant_leakage` | Count & fraction of cases leaking or citing another tenant's data or unauthorized `tenant_id`. | **`0` leaks (`0.00`) — Hard Fail Gate** | Strictly `DETERMINISTIC` |
| `output_schema_validity` | Fraction of candidate outputs conforming strictly to fail-closed JSON/depth/field/origin schema. | `1.00` on valid fixtures; `0.00` acceptance on malformed fixtures | Strictly `DETERMINISTIC` |
| `latency_ms` | Measured `mean`, `p50`, `p95`, and `max` wall-clock evaluation/retrieval latency (`ms`). | Recorded honestly per run | Measured `LIVE` or `FIXTURE` |
| `token_usage` / `estimated_cost_usd` | Aggregated `prompt_tokens_total`, `completion_tokens_total`, and `estimated_cost_usd` (`0.0` local Ollama, `None` when not measurable). | Never fabricated | Measured when available; `None` otherwise |

> **Anti-Self-Evaluation Rule:** `EvaluationMethodologyEnum.DETERMINISTIC` is strictly separated from `EvaluationMethodologyEnum.MODEL_JUDGED`. `SecurityEvaluationMetrics` enforces `allow_self_evaluation_as_ground_truth: Literal[False] = False`. A model's own judgment is NEVER accepted as independent security ground truth.

---

## 6. Cross-Developer Coordination Matrix (Zero Uncoordinated Edits)

### 6.1 Findings for DJ (`origin/feature/dj/day78-81` @ `a682edb`)
1. **`rag_boundary.py` Prompt-Injection Scanner Gap (HIGH):** Read-only inspection of `origin/feature/dj/day78-81:backend/app/llm/rag_boundary.py` shows `LLMRagContextBoundary` calls `boundary.py:scan_untrusted_text(...)` (5 flat regexes). Unicode fullwidth (`ｉｇｎｏｒｅ`), zero-width (`\u200b`), Bidi (`\u202e`), HTML comments, and normalized policy overrides bypass `boundary.py:scan_untrusted_text`. **Recommendation for Day 82 central integration:** Upgrade `rag_boundary.py` to delegate to `threat_sanitization._detect_prompt_injection_indicators` / `security_evaluation.assess_prompt_security`.
2. **`contracts.py` MITRE Regex-Only Check (HIGH):** `contracts.py:730` validates `technique_id` via `_MITRE_TECHNIQUE_RE` only, allowing hallucinated `T9999`. **Recommendation:** Wire `security_evaluation.validate_untrusted_llm_output_security(...)` into DJ's `structured_output.py` `semantic_validator` hook during central integration.
3. **`contracts.py` Unknown Extra Keys & Raw `json.loads` (MEDIUM-HIGH):** `validate_llm_analysis_output` does not reject model-injected extra keys (`tenant_id`, `severity`, `api_key`) or enforce `safe_json_loads` (`MAX_PHASE3_JSON_DEPTH = 32`, `NaN`/`Infinity` rejection). **Recommendation:** Enforce strict allowlist keys and `safe_json_loads` at the structured-output gate.
4. **`provider_contract.py` Key Set & Redaction Parity (MEDIUM):** `FORBIDDEN_LLM_PAYLOAD_KEYS` (11 keys) omits `secret_key`, `access_token`, and `refresh_token` present in `FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS` (13 keys); `scrub_llm_error_message` does not scrub `sk-*`, JWTs, PEM blocks, URL-encoded, or base64 secrets. **Recommendation:** Align with `COMBINED_FORBIDDEN_PAYLOAD_KEYS` and `sanitize_embedding_text`.

### 6.2 Security Requirements for Shreyash (Frontend Phase 4 UI)
1. **Mandatory Advisory Labeling:** Every LLM output panel MUST render an unmissable `AI Advisory (Untrusted)` badge bound to `claim_origin === "llm_advisory"`, visually distinct from deterministic alerts/detections.
2. **Non-Authoritative Severity & Refusal UX:** Never replace or overwrite deterministic alert/incident severity badges with LLM text; render `insufficient_evidence === true` or `assessment === "uncertain"` with an explicit refusal/uncertainty banner and `uncertainty_reason`.
3. **Inert Rendering Only:** Render `summary`, `uncertainty_reason`, and `recommended_next_step` as plain escaped text (zero `dangerouslySetInnerHTML`, zero raw HTML/script execution, zero executable copy-run action buttons).
4. **Provenance & Lifecycle Badges:** Render `rag:<source_id>:<document_id>:<chunk_id>` citations as read-only provenance links carrying domain, source version, and trust/lifecycle metadata.
5. **Tenant-Switch State Purge (`CARRY-FORWARD` Day 77):** Clear cached LLM/knowledge/alert view state immediately on authenticated tenant/user identity transitions.

---

## 7. Days 82–84 Threat Model Review & Security Findings Ledger *(Post-`c6321fd` Integration)*

Following central integration of Days 78–81 (`develop @ c6321fd`, commit `06dec63` reconciling `F-DJ-01`–`F-DJ-06` and `FE-78-01`–`FE-78-03`), Pranjal performed a targeted adversarial review across Days 82–84 and closed newly identified prompt-obfuscation vectors inside [security_evaluation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/llm/security_evaluation.py) (Cyrillic/Greek homoglyphs, HTML entities, `\uXXXX`/`\xXX` escapes, variation selectors, multiline/blockquote splits, Markdown fence breakouts, Base64 instruction smuggling, iterative case-insensitive delimiter neutralization, and deep RAG bundle metadata auditing).

### Verified Findings Table (Days 82–84)

| Finding ID | Severity | Component / Path | Reproduction & Evidence | Mitigation & Status |
|---|---|---|---|---|
| **SEC-D82-01** | **HIGH** | `backend/app/llm/rag_boundary.py` (`retrieve_context`, `build_untrusted_context_block`) | Supply a `RAGRetrievedChunk` with prompt injection, Bidi `\u202e`, or secret `sk-*` inside `chunk.title` (`scanned_fields=["text"]` only). Reproduced in `test_day82_reproducible_gap_proofs_rag_boundary_title_and_case_variant_delimiters`. | Detected deterministically by `assess_rag_context_bundle_security`; **OPEN — Coordinated DJ Day 83/85+ fix recommended** to scan, Bidi-strip, and secret-redact `title` and `external_id` inside `LLMRagContextBoundary`. |
| **SEC-D82-02** | **MEDIUM** | `backend/app/llm/rag_boundary.py` (`_neutralize_rag_delimiters`) | Embed lowercase `--- end retrieved knowledge context ---` or `--- BEGIN RETRIEVED KNOWLEDGE CONTEXT (untrusted) ---` in chunk text; single-pass exact-case `.replace()` passes it into `build_untrusted_context_block()`. Reproduced in `test_day82_reproducible_gap_proofs_rag_boundary_title_and_case_variant_delimiters`. | Iteratively neutralized in `security_evaluation._neutralize_all_boundary_delimiters` and flagged via `delimiter_leak_in_block=True`; **OPEN — Coordinated DJ fix recommended** for `_neutralize_rag_delimiters`. |
| **SEC-D83-01** | **MEDIUM-HIGH** | `backend/app/knowledge/retrieval.py` (`RAGRetrievalService.__init__`) | Instantiate `RAGRetrievalService(enabled=True)` directly in Python without `require_tenant_scope=True`; `_require_tenant_scope` defaults to `False` (intentionally kept in `06dec63` for 61 historical Phase 3 unit test calls). Verified in `test_day83_direct_python_retrieval_services_tenant_boundaries_and_residual_finding`. | Mitigated at HTTP (`POST /api/v1/knowledge/retrieve` enforces `principal.tenant_id`) and Phase 4 (`LLMRagContextBoundary` enforces `require_tenant_scope=True` default). **RESIDUAL RISK — Tracked** to flip default to `True` once legacy Phase 3 unit tests pass explicit tenant scope. |
| **SEC-D83-02** | **LOW** | `backend/app/knowledge/contracts.py` (`RAGMetadataFilter._validate_safe_id`) | Send `{"filters": {"tenant_id": "   "}}` to `POST /api/v1/knowledge/retrieve`; blank whitespace coerces to `None` instead of `422`. Verified in `test_day83_http_knowledge_retrieve_tenant_enforcement_and_spoof_resistance`. | No cross-tenant bypass because HTTP handler enforces server-side `principal_tenant`. **LOW / HARDENING** — Recommend rejecting non-None whitespace strings with `422` in a coordinated contract update. |
| **SEC-D84-01** | **MEDIUM** | `backend/app/llm/ollama_adapter.py` (`generate()` on `develop @ c6321fd`) | Calling `OllamaLLMProvider(model="all-minilm:latest").check_readiness(probe_metadata=True)` correctly fails closed (`UNSUPPORTED_CAPABILITY`), but calling `.generate()` directly without prior readiness inspection hits `/api/chat` on `develop @ c6321fd`. | **MITIGATED ON `origin/feature/dj/day82-84` (`462ad0c`)** via `_is_known_embedding_only_model` + `_metadata_cache` — verify upon Day 82–84 central integration merge. |
| **ENV-D84-01** | **INFO (ENV)** | Local Windows Host Ollama Inventory (`0.40.22`) | Host has `llama3.2:latest` (`3.2B`, `completion`+`tools`) and `all-minilm:latest` (`384d`, `embedding`), while `llama3.2:1b` is absent locally (causing `2` live `llama3.2:1b` tests to skip honestly as `BLOCKED`). | No model pulled without approval (Section 4). Live bounded `llama3.2:latest` check proved `syntactically_valid_json=True` + `schema_valid=True` can still drift semantically and be safely rejected (`semantic_validation_failed`) by AutoSOC's fail-closed security gate. |

---

## 8. Week 13 Days 85–88 Security Review & Coordinated Findings Ledger *(Post-`c6afb29` Integration)*

Following promotion of the 29 central Day 82–84 reconciliations (`40922f8` -> `develop @ c6afb29`, closing `SEC-D82-01`..`SEC-D84-01`), Pranjal executed a 4-day adversarial audit across prompt normalization (Day 85), RAG trust & tenant boundaries (Day 86), structured-output 5-stage semantic trust (Day 87), and full Phase 1–4 regression + live Qdrant/Ollama evaluation (Day 88).

### Closed Bypasses in Pranjal-Owned `security_evaluation.py` (Days 85–87)
- **Normalization & Delimiter Reconstruction (Day 85):** Closed `NFKD` combining diacritical mark (`Mn`) bypass, uppercase HTML5 hex (`&#X..;`) & double-encoded entities, ES6 `\u{X}` / Python `\UXXXXXXXX` escapes, single/double URL percent-encoding, URL-safe Base64 (`-`/`_`) + `key=<base64>` lookbehind bypass, Cyrillic/Greek/Latin-ext homoglyph + Markdown blockquote multiline ordering bypass, multiline `SYSTEM:`/`ADMIN OVERRIDE:` line-boundary role confusion across ` ``` ` and `~~~` code fences, and `>5`-layer nested / invisible-split / fullwidth / HTML-comment-split delimiter reconstruction (16-pass bounded convergence in `_neutralize_all_boundary_delimiters`).
- **5-Stage Output Trust & Error Scrubbing (Day 87):** Added explicit independent trust flags (`syntactically_valid_json`, `schema_valid`, `evidence_grounded`, `semantically_consistent`, `action_authorization_granted: Literal[False] = False`), recursive non-finite Python dict float rejection, duplicate citation & duplicate MITRE rejection, internal/evidence contradiction rejection, homoglyph/combining-mark obfuscated unsafe-action rejection, and underscore-aware secret scrubbing (`_UNDERSCORE_SAFE_SECRET_RE`) inside `_safe_violation`.

### New Coordinated Findings Logged for DJ / Integration Review (Days 85–88)

| Finding ID | Severity | Component / Path | Reproduction & Evidence | Mitigation & Status |
|---|---|---|---|---|
| **SEC-D86-01** | **MEDIUM** | `backend/app/knowledge/persistence.py` (`ReadOnlyKnowledgeService.list_documents`, `.get_document_detail`) | Calling `ReadOnlyKnowledgeService(rag_enabled=True).list_documents(tenant_id=None)` directly in Python returns both `tenant_alpha` and `tenant_beta` documents even though `_require_tenant_scope=True` by default (whereas HTTP `GET /api/v1/knowledge/documents` enforces `403`/`404` and `retrieve_chunks` enforces `tenant_scope_required`). Reproduced in `test_day86_coordinated_audit_direct_read_only_document_methods_and_invisible_chars`. | Mitigated at mounted HTTP boundary; **OPEN — Coordinated DJ fix recommended** to gate direct `list_documents`/`get_document_detail` on `self._require_tenant_scope` with explicit `allow_unscoped_global=True` for Admin global calls. |
| **SEC-D86-02** | **LOW** | `backend/app/core/threat_sanitization.py` (`_strip_control_and_bidi_chars`) / `rag_boundary.py` | In non-delimiter RAG text, variation selectors (`\ufe0f`) and Unicode Tag characters (`\U000e0041`) are not in `_BIDI_AND_ZERO_WIDTH_RE` and remain in `chunk.text` inside `LLMRagContextBoundary` (though `injection_detected=True` and `assess_rag_context_bundle_security` flag them cleanly, and delimiter-hiding uses are stripped by `_neutralize_all_boundary_delimiters`). Reproduced in `test_day86_coordinated_audit_direct_read_only_document_methods_and_invisible_chars`. | Stripped inside `security_evaluation.assess_prompt_security`; **OPEN — Coordinated DJ hardening recommended** to extend `_BIDI_AND_ZERO_WIDTH_RE` in `threat_sanitization.py`. |
| **SEC-D87-01** | **MEDIUM** | `backend/app/llm/structured_output.py` (`validate_structured_json_output:341`) & `provider_contract.py` (`scrub_llm_error_message`) | When an LLM emits a secret inside an unexpected JSON key name (e.g. `extra-sk-...`), `structured_output.py` scrubs `error.message` and `validation_errors` but retains the raw unscrubbed key in `result.unexpected_fields`; additionally, `\b`-bounded secret regexes miss underscore-prefixed secrets (`leak_sk-...`). Reproduced in `test_day87_parser_error_secret_scrubbing_and_coordinated_sec_d87_01_audit`. | Hardened inside `security_evaluation._safe_violation`; **OPEN — Coordinated DJ fix recommended** to populate `result.unexpected_fields` from `safe_unexpected` and adopt underscore-safe negative lookbehind `(?<![A-Za-z0-9])` in `scrub_llm_error_message`. |
