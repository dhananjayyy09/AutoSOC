# AutoSOC — Week 10 Daily Implementation Plan (Pranjal: Cybersecurity Validation, Threat Intelligence, MITRE ATT&CK, IOC & Retrieval Evaluation)

**Status:** `DAY_64_COMPLETED | DAYS_65_70_PROPOSED_FOR_PROJECT_OWNER_REVIEW`
**Owner:** Pranjal *(Cybersecurity Pipeline, Detection & Threat-Intelligence Validation, IOC Analysis, MITRE ATT&CK Mapping, Adversarial Security Testing & Retrieval Evaluation)*
**Phase / Roadmap Position:** Phase 3 — Threat Intelligence and Knowledge Layer *(Weeks 8–11, Days 50–77; Immutable 36-Week / 11-Phase Roadmap)* | **Week 10 (Days 64–70)**
**Starting Integrated Baseline:** `develop` @ `61489fe` (`merge: integrate AutoSOC Day 61-62` merging `integration/day61-62` `7cebe66` / `13447b9`, accepted `ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`) + **Day 63 Week 9 Security Closeout** ([Day63_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day63_Pranjal_Implementation_Report.md))
**Prior Week Plans & Integration Reports:** [Week8_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week8_Pranjal_Daily_Plan.md) | [Week9_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week9_Pranjal_Daily_Plan.md) | [Day61-62_Central_Integration_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day61-62_Central_Integration_Report.md)

> **Planning Gap & Governance Notice:** When inspecting `docs/security/weekly-plans/` at Week 10 kickoff, no pre-existing approved `Week10_Pranjal_Daily_Plan.md` was present. Per governance rules (`§2` & `§8`), Day 64 executes only the explicitly authorized combined-prompt security/evaluation/MITRE/IOC regression tasks derived from the accepted Days 61–62 central integration recommendations, while **Days 65–70 are documented strictly as a roadmap-aligned proposal for Project Owner review**. Work remains strictly inside **Phase 3 (Days 50–77)**: immutable Phase 2 migrations (`001`–`012`), `12` ORM tables, `40` mounted read-only OpenAPI routes, default disabled ingestion/RAG/LLM flags, `ChangeLog.md`, `Decisions.md`, `Flow.md`, and other developers' weekly plans remain untouched, with **zero Phase 4+ features** (LLM triage/reasoning, LangGraph, ML/SHAP scoring, Neo4j, SOAR, OpenAI) and **zero external TI feed polling or signed STIX activation**.

---

## 1. Phase 3 and Week 10 Scope (Pranjal Responsibilities Only)

Aligned with the immutable 36-week roadmap (Phase 3 Weeks 8–11) and building on Week 9 closeout (`Day 63`):
1. **Week 10 Neural & Deterministic Retrieval Rigor:** Expand live local Ollama (`all-minilm`, `384d`) ground-truth retrieval evaluation beyond single-document sanity baselines (`P@3` ceiling `0.333`) to long >512-token multi-chunk documents, all `6` canonical domains, multi-relevant clusters, zero-relevant/out-of-domain queries, lexical distractors, and adversarial false-positive traps—preserving strict separation between `LIVE_OLLAMA_NEURAL_EVALUATION`, `DETERMINISTIC_FIXTURE_EVALUATION`, and `MOCK_PROVIDER_CONTRACT_TEST`.
2. **MITRE ATT&CK & IOC Boundary Hardening:** Maintain the bounded offline MITRE ATT&CK baseline (`14` Enterprise tactics, `64` curated techniques, `REQ-OUTPUT-004` quarantine for out-of-catalog/malformed IDs) and fail-closed multi-source IOC conflict preservation without external feed activation.
3. **Approval-Gated Future Readiness (Proposal Only):** Prepare advisory security review criteria for signed offline Enterprise STIX bundle verification (`L-37`) and multi-tenant corpus reconciliation pending Project Owner authorization.

---

## 2. Week 10 Day-by-Day Plan (Days 64–70)

### Day 64 — Week 10 Kickoff: Expanded Neural Retrieval Benchmark & MITRE/IOC Quarantine Regression `[COMPLETED]`
- **Objective:** Launch Week 10 atop Day 63 closeout by executing an expanded live Ollama `all-minilm` (`384d`) benchmark addressing the Days 61–62 central integration evaluation limits, alongside full MITRE/IOC/tenant/cursor security regression.
- **Tasks Executed:**
  1. Documented the absent pre-existing Week 10 approved plan gap and created this Pranjal-only Week 10 plan grounded in the 36-week roadmap and Day 61–62 central integration recommendations (`§27`).
  2. Verified bounded offline MITRE ATT&CK (`14` tactics, `64` techniques, `T9999`/`BAD_ID` quarantine), bounded offline `ingest_stix_bundle(...)` HTML/script/prompt-injection neutralization with zero external polling (`signed Enterprise STIX bundle ingestion` remains **`DEFERRED`**), RFC 2606 / evidence-missing IOC fail-closed downgrade to `UNKNOWN`, multi-source conflicting IOC preservation (`CONFLICTING` -> `effective_verdict=UNKNOWN`, `is_operationally_eligible=False`), scroll cursor tampering/replay rejection, and document/chunk tenant metadata mismatch rejection.
  3. Executed `LIVE_OLLAMA_NEURAL_EVALUATION` on host Ollama `all-minilm` (`384d`, `api_mode="embed"`, `chunk_size=700`, `chunk_overlap=80`) and isolated ephemeral live Qdrant (`autosoc_d64_neural_*`, verified deleted post-test): `20` documents (`25` chunks) spanning all `6` domains, `2` long >512-token multi-chunk documents (`>=3` chunks each), `5` multi-relevant paraphrase queries (`2–3` relevant docs each), `2` late-chunk (`chunk_index >= 1`) tail queries beyond 512 tokens, `3` similar-lexical benign distractors, `2` cross-tenant traps (`tenant-beta-trap`), `4` expired/revoked/untrusted(`True` & `None`) traps, and `3` zero-relevant/adversarial false-positive queries.
- **Deliverables:** [test_day63_64_security_closeout_and_neural_eval.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day63_64_security_closeout_and_neural_eval.py) & [Day64_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day64_Pranjal_Implementation_Report.md).

### Days 65–66 — Multi-Chunk Tail Boundary Analysis & Offline STIX Signature/Provenance Schema Review `[PROPOSED FOR PROJECT OWNER REVIEW]`
- **Proposed Objective:**
  1. Analyze boundary tradeoffs (`512`-token Ollama truncation behavior vs `700`/`500`-char `chunk_knowledge_document` spans) on longer multi-section SOC playbooks and advisories, and evaluate calibrated `min_score` thresholds to eliminate low-similarity false positives (`<= 0.40`).
  2. Draft an **offline-only, non-executing** design specification & verification checklist for future signed Enterprise STIX 2.1 bundle verification (`L-37`: SHA-256 manifest, detached signature check, max bundle/object limits, quarantine behavior) for Project Owner approval—without enabling external feed downloads.
  3. Verify any Project-Owner-approved backend timeout decouplings from DJ (`QdrantService` `INFRA_CONNECT_TIMEOUT_SECONDS` `3.0s` cap noted in `Day61-62_Central_Integration_Report.md`) under security regression.

### Days 67–68 — Gated SQL/API & Cross-Entity Provenance Security Deep Audit `[PROPOSED FOR PROJECT OWNER REVIEW]`
- **Proposed Objective:** If Project Owner approves Migration `013` / `014+` or `/api/v1/auth/login` mounting (`Decision #6`), validate live SQL+Qdrant provenance reconciliation, cross-tenant RBAC, signed-in audit trail integrity, and multi-source IOC expiration sweeps across all `6` domains without weakening fail-closed defaults.

### Days 69–70 — Week 10 Adversarial QA, Regression Matrix & Closeout Handoff `[PROPOSED FOR PROJECT OWNER REVIEW]`
- **Proposed Objective:** Execute combined Week 8–10 Phase 3 security regression, full backend/Phase 2 integrity suites, live vs deterministic benchmark reconciliation, and Week 10 closeout report preparation into Week 11 (`Days 71–77`, final Phase 3 week).
