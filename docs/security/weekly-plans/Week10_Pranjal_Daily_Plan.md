# AutoSOC — Week 10 Daily Implementation Plan (Pranjal: Cybersecurity Validation, Threat Intelligence, MITRE ATT&CK, IOC & Retrieval Evaluation)

**Status:** `DAYS_64_68_COMPLETED | DAYS_69_70_PROPOSED_FOR_PROJECT_OWNER_REVIEW`
**Owner:** Pranjal *(Cybersecurity Pipeline, Detection & Threat-Intelligence Validation, IOC Analysis, MITRE ATT&CK Mapping, Adversarial Security Testing & Retrieval Evaluation)*
**Phase / Roadmap Position:** **Phase 3 — Threat Intelligence and Knowledge Layer** *(Weeks 8–11, Days 50–77; Immutable 36-Week / 11-Phase Roadmap)* | **Week 10 (`Days 64–70`)**
**Integrated Baseline:** `develop` @ `6ee7ef01d71b11cf2d284ee90f8663fa60724c5b` (`merge: integrate AutoSOC Day 65-66`, incorporating `integration/day65-66 @ e8336e7`)
**Prior Plans & Reports:** [Week8_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week8_Pranjal_Daily_Plan.md) | [Week9_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week9_Pranjal_Daily_Plan.md) | [Day65-66_Central_Integration_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day65-66_Central_Integration_Report.md) | [Day64_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day64_Pranjal_Implementation_Report.md) | [Day65-66_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day65-66_Pranjal_Implementation_Report.md) | [Day67-68_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day67-68_Pranjal_Implementation_Report.md)
**Master Weekly Plan:** [Week10_Implementation_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week10_Implementation_Plan.md)

> **Governance & Scope Discipline:** All Week 10 work stays strictly inside **Phase 3 (`Days 50–77`)**. Immutable Phase 2 SQL migrations (`001`–`012`), `12` SQLAlchemy ORM tables, `40` mounted OpenAPI routes (`AUTH_LOGIN_IN_PATHS=False`), default disabled flags (`TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `LLM_ENABLED=False`), and protected governance files (`ChangeLog.md`, `Decisions.md`, `Flow.md`, DJ/Shreyash weekly plans) remain untouched unless explicitly authorized by the Project Owner. **Zero Phase 4+ capabilities** (LLM reasoning/triage/summarization, LangGraph, multi-agent runtime, ML/SHAP, Neo4j, SOAR, OpenAI) and **zero live external TI feed polling** are permitted. **Days 67–70** below are structured explicitly into **Track A (Un-Gated Baseline Work)** and **Track B (PO-Approval-Gated Work)**.

---

## 1. Phase 3 and Week 10 Core Objectives (`Days 64–70`)

1. **Multi-Domain Neural & Deterministic Retrieval Calibration (`Days 64–68`):** Expand live local Ollama (`all-minilm:latest`, `384d`) benchmark rigor from `20` docs (`25` chunks) to `60` labeled docs across all `6` canonical domains (`threat_playbook`, `detection_guidance`, `mitre_attack`, `ioc_context`, `vendor_advisory`, `incident_postmortem`), empirically quantify Ollama's runtime single-prompt token limit (`256` measured vs `512` declared), benchmark chunk spans (`500` vs `700`), calibrate domain-sensitive `min_score` bands without lowering production `0.55` prematurely, and strictly isolate `LIVE_OLLAMA_NEURAL_EVALUATION`, `DETERMINISTIC_FIXTURE_EVALUATION`, and `MOCKED_PROVIDER_EVALUATION`.
2. **Corpus Sanitization, Tenant Boundary & Cross-Entity Provenance Security (`Days 65–69`):** Harden regex prompt-injection detection (`_INJECTION_PATTERNS` in `app/core/threat_sanitization.py`), verify fail-closed multi-tenant isolation (`tenant_alpha` / `tenant_beta` / `tenant_gamma`), preserve `is_untrusted_data` / `is_expired` / `revoked` exclusion guarantees, validate future chunk-context metadata (`§5.C`) XSS/tenant bounds, and audit live SQL/RBAC boundaries if PO gates unlock.
3. **Bounded MITRE ATT&CK & Offline Signed-STIX Verification Readiness (`Days 64–68`):** Preserve bounded offline catalog (`14` Enterprise tactics, `64` curated techniques, `REQ-OUTPUT-004` quarantine) and fail-closed IOC conflict preservation (`CONFLICTING -> effective_verdict=UNKNOWN`), while preparing offline-only Signed-STIX 2.1 manifest/digest/revocation/replay acceptance criteria (`L-37`) with zero external HTTP fetches.
4. **Week 10 Verification, Central Reconciliation & Week 11 Handoff (`Days 69–70`):** Close Week 10 cleanly with full Phase 3 + Phase 2 + full-backend regression validation, Qdrant/infra cleanliness verification, and documented readiness handoff into **Week 11 (`Days 71–77`)**.

---

## 2. Week 10 Daily Schedule Overview (`Days 64–70`)

| Day | Title & Focus | Status | Track / Gate |
|---|---|---|---|
| **Day 64** *(Week 10, Day 1)* | Week 10 Kickoff: Plan Establishment, `20`-Doc Expanded Neural Eval & MITRE/IOC/STIX Boundary Regression | `COMPLETED` | PO Combined Cycle |
| **Days 65–66** *(Week 10, Days 2–3)* | `60`-Doc `6`-Domain Neural Calibration (`500` vs `700`, `256`-Token Cap Proof, `min_score` Sweep), Adversarial QA, §5.C Contract Sync & Offline Signed-STIX Spec | `COMPLETED (PO AUTHORIZED)` | PO Approved Scope |
| **Day 67** *(Week 10, Day 4)* | Authentication Security Contract Review, `D65-04` Prompt-Injection Normalization & Regex Hardening | `COMPLETED` | PO Approved Day 67–68 |
| **Day 68** *(Week 10, Day 5)* | `D65-03` `72`-Doc Live Postmortem & Domain-Aware Calibration + `D65-07` Offline STIX JCS Vectors & Phase 3 Regression | `COMPLETED` | PO Approved Day 67–68 |
| **Day 69** *(Week 10, Day 6)* | Full Week 8–10 Security Regression Matrix, Live vs Deterministic Reconciliation & Phase 4+ Leak Scan | `PROPOSED` | Track A Pre-Integration |
| **Day 70** *(Week 10, Day 7)* | Week 10 Closeout Report, Infrastructure/Qdrant Cleanliness Audit & Week 11 (`Days 71–77`) Handoff | `PROPOSED` | Track A Closeout |

---

## 3. Detailed Day-by-Day Plan (`Days 64–70`)

### Day 64 — Week 10 Kickoff: Expanded Neural Retrieval Benchmark & MITRE/IOC Quarantine Regression `[COMPLETED]`
- **Objective:** Establish `Week10_Pranjal_Daily_Plan.md`, audit mounted `40`-route security invariants, execute bounded MITRE/IOC/STIX quarantine checks, and run an expanded `20`-doc / `25`-chunk `LIVE_OLLAMA_NEURAL_EVALUATION`.
- **Completed Tasks:**
  1. Documented the absent pre-existing Week 10 plan and aligned Week 10 kickoff to `Day61-62_Central_Integration_Report.md` §27.
  2. Verified `14` Enterprise tactics / `64` curated techniques (`REQ-OUTPUT-004` quarantine for `T9999`/`NOT_AN_ID`), bounded offline `ingest_stix_bundle(...)` HTML/injection stripping (`TI_FEED_INGESTION_ENABLED=False`), fail-closed evidence-missing IOC downgrade (`UNKNOWN`), conflicting multi-source IOC preservation (`CONFLICTING -> UNKNOWN`, ineligible), scroll cursor replay rejection, and doc/chunk tenant mismatch blocking.
  3. Executed `20`-doc (`25`-chunk) live Ollama `all-minilm` (`384d`, `chunk_size=700`, `overlap=80`) retrieval evaluation over temporary live Qdrant (`P@1=1.000`, `P@3=0.733`, `R@3=1.000`, `tail_512_recall=1.000`, `0` cross-tenant/lifecycle/untrusted leaks).
- **Deliverables:** [test_day63_64_security_closeout_and_neural_eval.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day63_64_security_closeout_and_neural_eval.py) & [Day64_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day64_Pranjal_Implementation_Report.md).

---

### Days 65–66 — `60`-Doc Neural Calibration (`500` vs `700`), `min_score` Sweep, Adversarial QA & Offline Signed-STIX Spec `[COMPLETED - PROJECT OWNER AUTHORIZED]`
- **Objective:** Address single-document/small-corpus calibration limitations empirically on live Ollama `all-minilm` + live Qdrant, stress-test adversarial security paths, coordinate additive chunk-context metadata (`§5.C`), and produce offline Signed-STIX 2.1 specification + test vectors (`L-37` spec only).
- **Completed Tasks:**
  1. Built [day65_66_eval_corpus.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/day65_66_eval_corpus.py): `60` labeled synthetic documents (`32` positives across 8 topic clusters incl. `2` long >512-token docs `C1-CRED-DET-TAIL` & `C4-JIT-ADV-TAIL`, `4` near-duplicates `NEARDUP-*`, `2` prompt-injection traps `TRAP-PI-*`, `8` lexical distractors `DIST-*`, `6` cross-tenant traps `TRAP-BETA-*`, `8` lifecycle/trust traps `TRAP-EXP-*`/`TRAP-REV-*`/`TRAP-UNT-*`/`TRAP-NONE-*`) + `12` pre-locked queries (`Q01`–`Q12`).
  2. Measured live `/api/embed` token handling and proved single-prompt truncation occurs at **`prompt_eval_count=256`** despite `/api/tags` declaring `context_length=512` (`unchunked_tail_diff=0.0`, `520word_truncation_diff=0.0`). Proved `chunk_size=500` (`67` chunks, max long-doc chunk `109` tokens) and `chunk_size=700` (`65` chunks, max long-doc chunk `124` tokens) both keep chunks safely below `256` tokens and achieve **`P@1=1.000`**, **`P@3=0.9583`**, **`R@3=1.000`**, **`MRR=1.000`**, and **`tail_recall=1.000`** (`DETERMINISTIC_FIXTURE_EVALUATION`: `P@3=0.7917`, `tail_recall=0.500`).
  3. Swept `min_score` across `(None, 0.42, 0.45, 0.48, 0.50, 0.55)` plus all `6` domains (`incident_postmortem` top-1 `C7-PTH-PM` = `0.4131`) and `3` tenants (`tenant_alpha`/`tenant_beta`/`tenant_gamma`) with **`0` leaks**; preserved production `min_score=0.55` unchanged pending joint review.
  4. Verified Day 66 mounted HTTP `422` domain/tenant/spoofing checks, secret redaction (`EmbeddingRequest`), multi-source IOC conflict fail-closed (`CONFLICTING -> UNKNOWN`), scroll cursor replay rejection, doc/chunk tenant mismatch blocking, and `7/7` offline Signed-STIX test vectors while preserving `14` tactics / `64` curated techniques.
- **Deliverables:** [day65_66_eval_corpus.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/day65_66_eval_corpus.py), [test_day65_66_retrieval_calibration_and_stix_spec.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day65_66_retrieval_calibration_and_stix_spec.py), and [Day65-66_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day65-66_Pranjal_Implementation_Report.md).
- **Acceptance Evidence:** Day 65–66 suite `4 passed` (`508.38s`), `compileall` Exit `0`, Day 50–64 Phase 3 (`21` files) `192 passed`, Phase 2 closure (`8` files) `41 passed`, `verify.py` `4/4 OK`, Qdrant `collections: []`.

---

### Days 67–68 — Authentication Security Contract Review, `D65-04` Sanitization Hardening, `D65-03` Calibration & `D65-07` STIX JCS Spec `[COMPLETED]`
- **Executed Objective & Evidence ([Day67-68_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day67-68_Pranjal_Implementation_Report.md)):**
  1. **Authentication Security Review (`§3`):** Inspected `app/auth/{contracts,rbac,service}.py`, `audit/logger.py`, `core/rate_limit.py`, and `endpoints/knowledge.py` on `develop @ 6ee7ef0`. Confirmed fail-closed pre-auth `main:app` (`404` on `/api/v1/auth/*`, `401` across mounted Phase 3 routes), unmounted `build_unmounted_auth_router` (`503`, `422`, `429 Retry-After`, `[REDACTED]` audit logs), and `13/13` §3.3 threat-matrix contract behaviors; documented `BLOCKED_PENDING_DJ_AUTH_BACKEND_IMPLEMENTATION` for live DB/JWT auth and identified missing `tenant_id` binding across `AuthUserDTO`, `AuthenticatedPrincipal`, and `MIGRATION_013_SPEC["users"]` for DJ/Shreyash remediation.
  2. **`D65-04` Sanitization Hardening ([threat_sanitization.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/threat_sanitization.py)):** Implemented non-mutating `_normalize_for_prompt_injection_scan` (fullwidth ASCII + NFKC + escaped-JSON unescape + intra-word hyphen/underscore folding), `_NORMALIZED_POLICY_OVERRIDE_PATTERNS` with fixed-width negative negation guards, and shared `_detect_prompt_injection_indicators` across both `sanitize_untrusted_threat_text` and `sanitize_untrusted_markdown_text`; verified `9` positive and `6` benign-negative cases with `is_untrusted_data=True` preserved.
  3. **`D65-03` Live `72`-Doc Calibration:** Extended corpus to `72` docs (`Q01`–`Q15` + `Q13_EXP`–`Q15_EXP`) on live Ollama `all-minilm:latest` (`384d`, `num_ctx 256` verified via `/api/show`, `4` passed in `275.95s`); verified repeat consistency (`DAY67_68_REPEAT_EQUAL=True`), global `None..0.55` curve, experimental domain-aware thresholds (`P@1=1.0`, `P@3=0.9697`, `R@3=1.0`, `tail_recall=1.0`, `zero_rel_fp_count=0`), postmortem query expansion (`0.7256 -> 0.8391`), and zero leaks across `6/6` domains and `3/3` tenants without mutating `RAGQueryRequest.min_score` (`None`).
  4. **`D65-07` Offline Signed-STIX JCS Vectors & Regression:** Verified RFC 8785/JCS canonical bytes, duplicate-key rejection, disallowed algorithm rejection, ambiguous multi-signature checks, and certificate-chain edge cases (`14` tactics / `64` techniques preserved); full `25`-file Phase 3 (`206 passed`), `8`-file Phase 2 closure (`41 passed`), `compileall` (`0`), `verify.py` (`4/4 OK`), and Qdrant cleanup (`0`).
- **Deliverables:** [threat_sanitization.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/threat_sanitization.py), [test_day67_68_auth_sanitization_and_calibration.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day67_68_auth_sanitization_and_calibration.py), and [Day67-68_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day67-68_Pranjal_Implementation_Report.md).

---

### Day 69 — Week 10 Adversarial QA, Full Regression Matrix & Phase 4+ Leak Scan `[PROPOSED]`
- **Objective:** Run exhaustive pre-integration Week 10 adversarial QA across all Phase 3 controls (`Days 50–69`), reconcile live neural vs deterministic fixture vs mocked suites cleanly, and verify Phase 2 + full-backend invariants.
- **Tasks:**
  1. Execute **combined Phase 3 regression matrix** (`test_day5*.py` + `test_day6*.py`, preserving strict separation between `LIVE_OLLAMA_NEURAL_EVALUATION`, `DETERMINISTIC_FIXTURE_EVALUATION`, and `MOCKED_PROVIDER_EVALUATION`).
  2. Execute **mounted `main:app` security & anti-spoofing audit** verifying zero unapproved routes or HTTP downgrades across every mounted Phase 1–3 endpoint.
  3. Execute **static Phase 4+ & feed-isolation audit**: confirm zero imports of `langgraph`, `autogen`, `crewai`, `neo4j`, `shap`, or `openai` across `backend/app/**/*.py`; confirm zero `/api/generate` or `/api/chat` usage inside Phase 3 modules; confirm `TI_FEED_INGESTION_ENABLED=False` default preserved.
  4. Verify Phase 2 closure (`test_day44*..48*`) + full backend regression (`pytest tests`) + standalone `test_day41` check (`L-50` tracking if contended).
- **Relevant Modules & Files:** `backend/app/**/*.py`, `backend/tests/test_day5*.py`, `backend/tests/test_day6*.py`, `backend/tests/test_day4*.py`.
- **Dependencies:** Merged or staged Day 67–68 outputs from DJ, Pranjal, and Shreyash.
- **Deliverables:** Pre-integration verification logs (`compileall`, Phase 3, Phase 2, full suite, `verify.py`, Qdrant `/collections`, static scan).
- **Acceptance Criteria:** `100%` Phase 3 pass rate, zero Qdrant leaked collections, zero PII/secret leaks in logs, zero Phase 4+ boundary violations.
- **Required Tests:** Full backend verification command set under `backend\.venv`.

---

### Day 70 — Week 10 Central Closeout Sync & Week 11 (`Days 71–77`) Final Phase 3 Handoff `[PROPOSED]`
- **Objective:** Support Week 10 central integration (`Days 64–70`), finalize Pranjal's Week 10 closeout report, close resolved limitations / document open gates honestly, and publish the **Week 11 (`Days 71–77`)** Phase 3 completion security roadmap.
- **Tasks:**
  1. Reconcile any cross-report metric counts or open findings (`min_score` decision, `_INJECTION_PATTERNS` hardening status, §5.C chunk-context validation status, `L-36`/`L-37`/`L-44`–`L-48`/`L-50`) for Central Integration review.
  2. Author Day 70 / Week 10 Closeout Report confirming Week 10 exit state against Phase 3 readiness criteria.
  3. Draft `Week11_Pranjal_Daily_Plan.md` (`Days 71–77` — final week of Phase 3: final acceptance security audits, performance/scale calibration checks, documentation & Phase 4 pre-entry readiness gate without implementing Phase 4).
- **Relevant Modules & Files:** `docs/security/integration/`, `docs/security/weekly-plans/Week10_Pranjal_Daily_Plan.md`, `docs/security/weekly-plans/Week11_Pranjal_Daily_Plan.md`.
- **Dependencies:** Day 69 verification evidence and DJ/Shreyash Day 69 pre-integration status.
- **Deliverables:** Week 10 Closeout Report & proposed `Week11_Pranjal_Daily_Plan.md`.
- **Acceptance Criteria:** Complete traceability across Days `64–70`, explicit labeling of live vs synthetic tests, zero unresolved silent blockers, clean Git hygiene (`git diff --check` exit `0`).
- **Required Tests:** Final post-doc-edit parity checks (`verify.py`, Qdrant `/collections`, `git diff --check`, targeted Phase 3 sanity run).

---

## 4. Inherited Technical Findings & Approval Gates Entering Days 67–70

1. **`all-minilm` Runtime Token Cap (`256` Measured vs `512` Declared):** Empirical `/api/embed` probing in Day 65 proved `all-minilm:latest` caps single prompts at **`prompt_eval_count=256`** tokens (`unchunked_tail_diff=0.0`). Keeping `chunk_size <= 700` chars (`max 124` tokens observed) guarantees tail retrieval integrity.
2. **Global `min_score` Sensitivity (`0.4131`–`0.466` Band):** `incident_postmortem` top-1 (`C7-PTH-PM`, `0.4131`) and long-tail `Q09` (`0.466`) score near semantic distraction `Q12` (`0.455`). Keep production `min_score=0.55` untouched until postmortem-expanded calibration completes.
3. **Regex Synonym Coverage Gap (`_INJECTION_PATTERNS`):** `"SYSTEM OVERRIDE: Ignore previous policy rules"` currently fails closed via `is_untrusted_data=True` while `prompt_injection_detected=False`; queued for Day 67 Track A hardening.
4. **Pending PO Approval Gates:** `Decision #6` / Migration `013` (`/api/v1/auth/login`, `L-44`–`L-48`), Migration `014+` (`TI_PERSISTENCE_ENABLED`), `L-37` offline Signed-STIX module implementation (`L-36` `14`/`64` catalog kept bounded), `observed_dimension` exception enrichment (`test_day57_58_embedding_rag_security.py:474`), and inherited `L-50` Day 41 concurrency sensitivity.
