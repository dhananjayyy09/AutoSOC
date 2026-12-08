# AutoSOC — Week 10 Master Implementation Plan

**Document Status:** `DAYS_64_66_COMPLETED | DAYS_67_70_PROPOSED_FOR_PROJECT_OWNER_APPROVAL`
**Phase:** **Phase 3 — Threat Intelligence and Knowledge Layer** *(Weeks 8–11, Days 50–77; Immutable 36-Week / 11-Phase Roadmap)*
**Project Week:** **Week 10 (`Days 64–70`)**
**Theme:** Multi-Domain Retrieval Calibration, Chunk-Context Coordination, Security Hardening & PO-Gated Readiness
**Verified Baseline:** `develop` @ `3d711b1374ae1b09a82d73480c9363b609abc2f2` (`merge: integrate AutoSOC Day 63-64`, incorporating `integration/day63-64 @ 64cdeca`) + **Pranjal Days 65–66 PO-Authorized Calibration** ([Day65-66_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day65-66_Pranjal_Implementation_Report.md))
**Phase 4 Boundary:** Begins strictly after **Day 77** — **zero Phase 4+ capabilities permitted in Week 10**

---

## 1. Verified Week 10 Entry & Mid-Week Baseline

### 1.1 Repository, Runtime & Database State (`develop @ 3d711b1`)
- **Database & ORM Governance:** Exact **`12` immutable SQL migrations (`001`–`012`)** matching **`12` SQLAlchemy ORM tables** (`assess_phase3_migration_readiness().execution_enabled == False`; zero `013` or `014+` DDL created).
- **Mounted API Surface:** Exact **`40` mounted OpenAPI paths** (`30` Phase 1–2 + `10` read-only Phase 3; `/api/v1/auth/login` unmounted `404` pending `Decision #6`).
- **Default Fail-Safe Flags (`Settings(_env_file=None)`):**
  - `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`
  - `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`
  - `LLM_ENABLED=False`
- **Host Infrastructure & Local Ollama Verified (`ASUS Vivobook`):**
  - `backend\verify.py`: **`4/4 OK`** (`postgres`, `redis`, `qdrant`, `kafka`).
  - Qdrant (`127.0.0.1:6333`): Clean post-run state (`collections: []`).
  - Ollama `v0.40.21`: `all-minilm:latest` (`digest=1b226e28...`, `384d`, `context_length=512` declared / **`prompt_eval_count=256`** empirical single-prompt cap) and `llama3.2:latest` (unused in Phase 3).
- **Bounded Offline MITRE Catalog:** `14` Enterprise tactics / `64` curated techniques (`REQ-OUTPUT-004` quarantine enforced; zero live external STIX feed downloads).

### 1.2 Role Weekly Plans Linked
- **DJ:** [Week10_DJ_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week10_DJ_Daily_Plan.md)
- **Pranjal:** [Week10_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week10_Pranjal_Daily_Plan.md)
- **Shreyash:** [Week10_Shreyash_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week10_Shreyash_Daily_Plan.md)

---

## 2. Authoritative Week 10 Objectives & Track Ownership (`Days 64–70`)

| Track | Scope & Technical Objective | Primary Owner(s) | Approval Gate |
|---|---|---|---|
| **A. Reliability, Timeout & `observed_dimension` Contract Clarity** | Preserve `QDRANT_OPERATION_TIMEOUT_SECONDS=15.0s` decoupled from `3.0s` connect / `2.0s` health probes, honest `verified_via_live_probe` / `observed_dimension` mismatch diagnostics, and clean chunk-context contract safety. | **DJ** (backend), **Shreyash** (diagnostics UI) | Day 64 completed; optional `EmbeddingDimensionMismatchError` enrichment gated (`Gate 4`) |
| **B. Multi-Domain Neural Calibration & `all-minilm` Context Bounds** | Measure `all-minilm` empirical truncation (`256` runtime tokens vs `512` declared), benchmark `chunk_size=500` vs `700` across `60` labeled `6`-domain docs, and calibrate domain-aware `min_score` bands (`0.42–0.45` candidate vs `0.55`, noting `incident_postmortem` `0.4131`). | **Pranjal** (corpus/metrics), **DJ** (chunker/retrieval config review) | Days 65–66 completed (`60` docs); Days 67–68 postmortem expansion (`Track A`) |
| **C. §5.C Chunk-Context Metadata Coordination** | Extend `RAGRetrievedChunk` (`ConfigDict(extra="forbid")`) with optional sanitized same-document fields (`context_window`, `parent_document_title`, `section_heading`, `is_tail_chunk`, `chunk_char_start`, `chunk_char_end`, `embedding_token_count`) and wire UI Knowledge Explorer cards cleanly. | **DJ** (schema/population) -> **Pranjal** (XSS/tenant QA) -> **Shreyash** (UI) | Coordinate first (`Track A`, no DB migration required) |
| **D. Corpus Sanitization & Adversarial Retrieval QA** | Widen `_INJECTION_PATTERNS` synonym coverage (`"Ignore previous policy rules"`), enforce `is_untrusted_data` / `is_expired` / `revoked` / multi-tenant isolation (`0` leaks), cursor replay checks, and `CONFLICTING -> UNKNOWN` IOC fail-closed guarantees. | **Pranjal** (validation/QA), **DJ** (`threat_sanitization.py`) | `Track A` (Days 66–69) |
| **E. Offline Signed-STIX 2.1 Verification Spec (`L-37`)** | Establish 14-point offline signature/manifest/digest/revocation/replay verification spec & test vectors (`7/7` passed) preserving `14` tactics / `64` techniques and zero external polling. | **Pranjal** (spec/vectors), **DJ** (future offline importer) | Spec completed Day 66; implementation gated (`Gate 3`) |
| **F. PO-Gated Auth (`Decision #6` / `013`) & Persistence (`014+`)** | Optional `/api/v1/auth/login` mounting (`LIVE_BROWSER_LIVE_API` unlock) and `ti_*` / `knowledge_*` SQL persistence reconciliation & RBAC audit. | **DJ** + **Pranjal** + **Shreyash** | Explicitly gated (`Gate 1`, `Gate 2`) — execute **only** with PO approval |

---

## 3. Codebase Readiness & Empirical Calibration Baseline (`Mid-Week 10`)

### 3.1 Verified Live vs Deterministic Empirical Measurements (`Days 64–66`)
- **`LIVE_OLLAMA_NEURAL_EVALUATION` (`60` Docs, `all-minilm:latest` `384d`, Live Qdrant):**
  - Empirical `/api/embed` single-prompt cutoff: **`prompt_eval_count=256`** tokens (`520word_truncation_diff=0.0`, `unchunked_tail_diff=0.0`).
  - `chunk_size=500` (`67` chunks, max long-doc chunk `109` tokens) vs `chunk_size=700` (`65` chunks, max long-doc chunk `124` tokens): both achieved **`P@1=1.000`**, **`P@3=0.9583`**, **`R@3=1.000`**, **`MRR=1.000`**, and **`tail_recall=1.000`** (`0` cross-tenant, lifecycle, or untrusted leaks).
  - Threshold sweep (`None`, `0.42`, `0.45`, `0.48`, `0.50`, `0.55`): `0.42–0.45` keeps `P@3=0.9583` and tail `Q09` (`0.466`), whereas `0.48–0.55` drops `Q09` (`0.466`) and `incident_postmortem` top-1 (`C7-PTH-PM`, `0.4131`). Global `min_score=0.55` stays untouched pending expanded postmortem evaluation.
- **`DETERMINISTIC_FIXTURE_EVALUATION` (Separate Synthetic Adapter):** `P@1=1.000`, `P@3=0.7917`, `tail_recall=0.500` — kept strictly separate from live neural metrics.

### 3.2 Open Non-Blocking Items Entering Days 67–70
1. **`origin` Branch Sync Check:** Ensure DJ & Shreyash Day 65–66 work is reconciled on shared integration branch before `contracts.py` / `frontend/` schema extensions.
2. **Regex Synonym Variant (`_INJECTION_PATTERNS`):** `"SYSTEM OVERRIDE: Ignore previous policy rules"` stayed safely `is_untrusted_data=True` while `prompt_injection_detected=False` due to literal pattern phrasing in [threat_sanitization.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/threat_sanitization.py#L65-L78).
3. **PO Approval Gates (`Gates 1–4`):** `/api/v1/auth/login` (`404` `Decision #6`, `L-44`–`L-48`), Migration `013`/`014+` (`L-32`/`L-33`), `L-37` offline Signed-STIX module, and `observed_dimension` mismatch exception enrichment (`test_day57_58_embedding_rag_security.py:474`), plus `L-50` Day 41 concurrency sensitivity.

---

## 4. Detailed Day-by-Day Master Schedule (`Week 10: Days 64–70`)

### Day 64 (Week 10, Day 1) — Kickoff & `observed_dimension` / `20`-Doc Neural Baseline `[COMPLETED]`
- **DJ:** Verified Qdrant timeout separation parity, preserved `observed_dimension` Day 57–58/61–62 semantics, confirmed `001`–`012` / `40`-route / flag freeze, created `Week10_DJ_Daily_Plan.md`.
- **Pranjal:** Executed `20`-doc (`25`-chunk) `all-minilm` live neural eval (`P@1=1.000`, `P@3=0.733`, `R@3=1.000`, `tail_512_recall=1.000`) & MITRE/IOC/STIX security checks, created `Week10_Pranjal_Daily_Plan.md`.
- **Shreyash:** Added `observed_dimension?: number | null` normalization & mismatch warnings cleanly across frontend diagnostics (`54` Jest suites / `538` tests, Edge CDP `EDGE_EXIT=0`), created `Week10_Shreyash_Daily_Plan.md`.

### Days 65–66 (Week 10, Days 2–3) — Expanded Neural Calibration, Security QA & Offline STIX Spec `[COMPLETED FOR PRANJAL]`
- **Pranjal *(PO-Authorized & Completed)*:** Built `60`-doc labeled corpus & `12` pre-locked queries (`Q01`–`Q12`), measured Ollama `all-minilm` `256`-token empirical cap, benchmarked `chunk_size=500` vs `700` & `min_score` sweep, validated mounted HTTP `422` / IOC conflict / cursor / tenant checks, delivered 14-point Offline Signed-STIX spec + `7/7` vectors, and proposed §5.C chunk-context metadata (`Day65-66_Pranjal_Implementation_Report.md`).
- **DJ & Shreyash Sync *(Verify Landing on Day 67)*:** Reconcile DJ's and Shreyash's Day 65–66 backend/frontend work onto the active integration baseline.

### Day 67 (Week 10, Day 4) — Contract Alignment (`§5.C`), Sanitization Hardening & Gated Sync `[PROPOSED]`
- **DJ:**
  - *(Track A)* Implement §5.C optional additive fields on `RAGRetrievedChunk` (`context_window`, `parent_document_title`, `section_heading`, `is_tail_chunk`, `chunk_char_start`, `chunk_char_end`, `embedding_token_count`) strictly inside same `(tenant_id, document_id)` with `sanitize_embedding_text`; add guardrail notes/checks for the `256`-token single-prompt ceiling; review `0.42–0.45` vs `incident_postmortem` calibration findings.
  - *(Track B, PO-Gated)* If approved: execute `Gate 1` (`/api/v1/auth/login` + Migration `013`) and/or `Gate 4` (`EmbeddingDimensionMismatchError` `actual_dimension` enrichment).
- **Pranjal:**
  - *(Track A)* Widen `_INJECTION_PATTERNS` (`threat_sanitization.py`) for policy-override synonyms; add expanded `incident_postmortem` calibration fixtures (`10–15` additional postmortem docs) to characterize sub-`0.45` score behavior.
  - *(Track B, PO-Gated)* Audit live auth/RBAC/session boundaries if `Gate 1` activates.
- **Shreyash:**
  - *(Track A)* Prepare DTO alignment (`types/index.ts`, `lib/api.ts`) for optional §5.C chunk-context fields once DJ commits contract changes; retain simulated vs live CDP separation.
  - *(Track B, PO-Gated)* Begin wiring `/login` -> `LIVE_BROWSER_LIVE_API` if `Gate 1` unlocks.

### Day 68 (Week 10, Day 5) — Chunk-Context Security QA, UX Rendering & Gated Provenance / Offline STIX `[PROPOSED]`
- **DJ:** Complete chunk-context population/truncation diagnostics; optional `L-50` Day 41 concurrency investigation; if `Gate 2`/`Gate 3` approved, implement `014+` repository parity or offline Signed-STIX module.
- **Pranjal:** Execute adversarial QA against §5.C chunk-context fields (zero cross-tenant/cross-doc neighbor snippet bleed, HTML/secret scrubbing, `<= 256`-token chunk validation); re-run `14`/`64` MITRE + IOC conflict regression; execute `Gate 2`/`Gate 3` security audit if authorized.
- **Shreyash:** Render bounded chunk-context metadata (`section_heading`, `is_tail_chunk` indicator, sanitized same-doc neighbor snippets, token/span readout) in Knowledge Explorer with zero client-side reranking; verify responsive/XSS/a11y Jest & CDP tests.

### Day 69 (Week 10, Day 6) — Cross-Team Pre-Integration & Full Regression Matrix `[PROPOSED]`
- **All Roles:**
  - Freeze feature edits and execute full regression: `compileall -q app tests`, combined Phase 3 suites (`test_day5*.py`, `test_day6*.py`, preserving strict live vs deterministic vs mocked separation), Phase 2 closure (`test_day4*.py`), standalone `test_day41` (`L-50`), frontend `tsc`/`lint`/`jest`/`next build`, and Edge CDP Stage A/B verification.
  - Execute static Phase 4+ / zero-external-polling audit across `backend/app/` and `frontend/src/`.

### Day 70 (Week 10, Day 7) — Week 10 Central Integration, Closeout & Week 11 Plan (`Days 71–77`) `[PROPOSED]`
- **Central Integration + All Roles:** Reconcile cross-report metric counts, resolve any Day 67–69 integration discrepancies cleanly, verify live `verify.py` (`4/4 OK`) and Qdrant cleanliness (`collections: []`), produce Week 10 Central Integration Report, and publish **Week 11 (`Days 71–77`)** final Phase 3 closeout plan.

---

## 5. Week 10 Exit Gate & Non-Goals Checklist

### Mandatory Exit Criteria (`End of Day 70`)
- `100%` pass rate across all Phase 3 regression suites (`Days 50–70`) with clean separation between `LIVE_OLLAMA_NEURAL_EVALUATION`, `DETERMINISTIC_FIXTURE_EVALUATION`, `MOCKED_PROVIDER_EVALUATION`, `LIVE_BROWSER_LIVE_API`, and `LIVE_BROWSER_SIMULATED_API`.
- Zero unapproved schema drift (`001`–`012` immutable unless `Gate 1`/`Gate 2` formally approved by Project Owner).
- Zero left-behind Qdrant collections (`GET http://127.0.0.1:6333/collections` -> `collections: []`) and clean `backend\verify.py` (`4/4 OK`).

### Strict Non-Goals (`Days 64–70`)
- No LangGraph, multi-agent orchestration, LLM narrative triage/chat (`/api/generate`, `/api/chat`), ML/SHAP explainability, Neo4j graph storage, automated SOAR actions, or OpenAI providers (`LLM_ENABLED=False`).
- No live external threat-intelligence feed polling (`TI_FEED_INGESTION_ENABLED=False`).
- No uncoordinated lowering of global `min_score` (`0.55`) without postmortem-calibrated cross-team sign-off.
