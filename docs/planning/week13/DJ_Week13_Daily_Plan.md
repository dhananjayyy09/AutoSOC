# AutoSOC — Week 13 Daily Implementation Plan (DJ: Phase 4 AI / LLM Foundation)

- **Owner:** DJ *(Architecture, Backend, AI Infrastructure, Orchestration, Integration & DevOps)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 13`, `Days 85–91` within the immutable 36-week / 11-phase AutoSOC roadmap)
- **Active Execution Batch:** Days 85–88 (`PROPOSED` implementation batch on branch `feature/dj/day85-88`)
- **Advisory Planning Batch:** Days 89–91 (`PROPOSED` — **ADVISORY ONLY; DO NOT IMPLEMENT**)
- **Starting Baseline Verified:** `develop` / `origin/develop` @ `c6afb295ca0eb2def45bd43ada45c44d04f75d93` *(merged Day 82–84 central integration `40922f8` cleanly with zero uncommitted leftovers)*
- **Classification Legend:**
  - `PROPOSED` — Newly allocated Week 13 daily work scoped strictly inside Phase 4 (`AI / LLM Foundation`).
  - `CARRY-FORWARD` — Open non-blocking findings, infrastructure dependencies, or approval gates carried forward from Days 82–84 closeout.
  - `ADVISORY ONLY` — Future Days 89–91 outline; must not be implemented, edited, or executed during Days 85–88.
- **Governance & Exclusions:** Zero OpenAI integration, zero Phase 5 multi-agent orchestration (`LangGraph`), zero Phase 6 explainability (`SHAP`), zero Neo4j or SOAR/automated containment actions, zero unapproved SQL migrations (`001–012` + `014` untouched), zero modifications to [`ChangeLog.md`](file:///c:/Users/ACER/Downloads/AutoSOC/ChangeLog.md), [`Decisions.md`](file:///c:/Users/ACER/Downloads/AutoSOC/Decisions.md), [`Flow.md`](file:///c:/Users/ACER/Downloads/AutoSOC/Flow.md), or sibling developers' plans/branches (`feature/shreyash/day85-88`). Disabled defaults (`LLM_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `TI_*=False`) and unmounted provisional routes (`POST /api/v1/llm/generate-structured`, `POST /api/v1/llm/context` -> `404`) remain intact.

---

## 1. Week 13 Master Schedule Overview (`Days 85–91`)

| Day | Title & Scope Batch | Classification | Status | Target Commit Discipline |
|---|---|---|---|---|
| **Day 85** | Provider Contract & Readiness Hardening *(Batch 1)* | `PROPOSED` + `CARRY-FORWARD` | `COMPLETED` | Committed & pushed on `feature/dj/day85-88` |
| **Day 86** | Structured-Output Contract Hardening *(Batch 1)* | `PROPOSED` | `COMPLETED` | Committed & pushed on `feature/dj/day85-88` |
| **Day 87** | RAG Boundary & Retrieval Integration Hardening *(Batch 1)* | `PROPOSED` + `CARRY-FORWARD` | `COMPLETED` | Committed & pushed on `feature/dj/day85-88` |
| **Day 88** | Integrated Backend Verification, Infra Audit & Closeout *(Batch 1)* | `PROPOSED` + `CARRY-FORWARD` | `COMPLETED` | Committed & pushed on `feature/dj/day85-88` |
| **Day 89** | Approval-Gated Provisional Endpoint Readiness *(Batch 2)* | `PROPOSED` | `COMPLETED` | `7c6b33a` on `feature/dj/day89-91` *(routes kept unmounted)* |
| **Day 90** | Bounded Context Window & Runtime Telemetry *(Batch 2)* | `PROPOSED` | `COMPLETED` | `e236e54` on `feature/dj/day89-91` |
| **Day 91** | Week 13 Backend Closeout & Full Regression *(Batch 2)* | `PROPOSED` | `COMPLETED` | Closeout commit on `feature/dj/day89-91` |

---

## 2. Carry-Forward Items & Workstation Dependencies

1. **`CARRY-FORWARD` (`ENV-D84-01` / Workstation Ollama Model Inventory):** Windows host `ollama.exe` `0.40.21` is installed (`C:\Users\ACER\AppData\Local\Programs\Ollama\ollama.exe`). Once `ollama.exe serve` is running (`127.0.0.1:11434`, `INSTALLED_AND_AVAILABLE`), only `all-minilm:latest` (`384d`, `context_length=512`, `num_ctx=256`, `capabilities=["embedding"]`) is present; zero generative completion models (`llama3.2:1b` / `llama3.2:latest`) are installed. Unapproved `ollama pull` operations are prohibited, so live completion inference checks are `BLOCKED` while live `/api/tags`, `/api/show`, embedding checks (`all-minilm:latest`), and live embedding-only completion rejection run `LIVE`.
2. **`CARRY-FORWARD` (`Docker Services Offline` on Dev Host):** Docker Desktop Linux engine pipe is not running on the local Windows workstation (`Postgres`, `Redis`, `Qdrant`, `Kafka` unreachable in `backend/verify.py` -> `BLOCKED`). Live DB/Redis/Qdrant integration checks must fail cleanly or skip as `BLOCKED` without altering `verify.py` or production settings.
3. **`CARRY-FORWARD` (`P2-DAY41-01`):** Inherited Phase 2 `test_day41_pg_concurrent_duplicates_and_rollback_isolation` concurrent Redis/Kafka timing race remains tracked separately without altering protected Phase 2 behavior.
4. **`CARRY-FORWARD` (Approval Gates Preserved):**
   - Decision `#6` / Migration `013` (`users` / `auth_audit_logs`) & Migration `015+` remain approval-gated.
   - Provisional POST endpoints (`/api/v1/llm/generate-structured`, `/api/v1/llm/context`) remain unmounted (`404`).
   - `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES` and `KNOWLEDGE_EMBEDDING_DIMENSION=384` remain unchanged.

---

## 3. Active Implementation Plan — Batch 1 (`Days 85–88`) `[PROPOSED]`

### Day 85 — Provider Contract & Readiness Hardening `[PROPOSED]`

- **Objective:** Ensure metadata readiness, model presence, chat/structured capability verification, and live inference verification remain strictly separated, while closing residual capability-reporting and failure-handling gaps across `OllamaLLMProvider`, `DeterministicFixtureLLMProvider`, and `LLMRuntimeService`.
- **Target Modules & Tests:**
  - [`backend/app/llm/ollama_adapter.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/ollama_adapter.py)
  - [`backend/app/llm/service.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/service.py)
  - [`backend/app/llm/provider_contract.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/provider_contract.py)
  - [`backend/app/llm/schemas.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/schemas.py)
  - `backend/tests/test_day85_provider_readiness_hardening.py` *(new)*
- **Implementation Tasks:**
  1. Audit `OllamaLLMProvider.capabilities` and `check_readiness(probe_metadata=False|True, probe_inference=False|True)`: ensure known embedding-only models (`all-minilm*`, `nomic-embed-text*`, `bge-*`, etc.) and cached `supports_completion=False` models NEVER report `supports_chat=True` / `supports_json_mode=True` / `supports_structured_output=True` OR `status=READY` even when `probe_metadata=False`.
  2. Audit `verify_inference`, `inspect_model_metadata`, HTTP `3xx` redirect refusal (`follow_redirects=False`), `max_response_bytes` enforcement before JSON parsing, bounded retries (`0` blind retry storms), `asyncio.CancelledError` propagation, and `scrub_llm_error_message` secret stripping across `OllamaLLMProvider`, `DeterministicFixtureLLMProvider`, and `LLMRuntimeService`.
  3. Reconcile `DeterministicFixtureLLMProvider` behavior so capability-disabled / empty-response / error-path invariants match `OllamaLLMProvider` (`MALFORMED_RESPONSE` on empty content, accurate `model_supports_completion` on `UNSUPPORTED_CAPABILITY`, and no completion capability advertisement when disabled).
  4. Verify live local Ollama workstation state (`INSTALLED_AND_AVAILABLE` via `ollama --version`, `/api/tags`, `/api/show`, live `all-minilm:latest` `UNSUPPORTED_CAPABILITY` completion rejection) without pulling models.
  5. Add focused unit/mocked/live-metadata tests in `backend/tests/test_day85_provider_readiness_hardening.py`.
- **Verification Commands (PowerShell):**
  ```powershell
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app tests
  .\.venv\Scripts\python.exe -m pytest tests/test_day85_provider_readiness_hardening.py tests/test_day82_runtime_readiness_hardening.py -v --tb=short
  ```
- **Acceptance Criteria:**
  - `probe_metadata=True` / `probe_metadata=False` cannot mark `inference_verified=True` without passing live/simulated `verify_inference`.
  - Known and `/api/show`-discovered embedding-only models fail closed (`UNSUPPORTED_CAPABILITY`, `available=False`, zero `/api/chat` traffic) and never advertise completion capabilities.
  - HTTP `3xx` redirects, timeouts, unavailable daemon, missing models, malformed JSON, and oversized payloads return normalized scrubbed `LLMErrorInfo` without leaking prompts or secrets.
  - Disabled-by-default flags (`LLM_ENABLED=False`) remain unchanged.

---

### Day 86 — Structured-Output Contract Hardening `[PROPOSED]`

- **Objective:** Harden strict JSON parsing, nesting-depth enforcement, non-finite constant rejection, unexpected/forbidden key handling, error/diagnostic redaction, and explicit separation of syntactic/schema validity from semantic trustworthiness (`semantically_verified`).
- **Target Modules & Tests:**
  - [`backend/app/llm/structured_output.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/structured_output.py)
  - [`backend/app/llm/contracts.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/contracts.py)
  - [`backend/app/llm/service.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/service.py)
  - `backend/tests/test_day86_structured_output_hardening.py` *(new)*
- **Implementation Tasks:**
  1. Audit `validate_structured_json_output`: ensure secret scrubbing and length/count bounds apply consistently to `unexpected_fields`, `validation_errors`, and diagnostic messages, and prevent unredacted secret leakage or crash paths from malformed `ValidationError` messages or `dict` inputs (`NaN`/`Infinity` floats in dicts, excessive nesting depth).
  2. Audit `validate_llm_analysis_output`: normalize zero-width / Bidi characters before running `_contains_forbidden_output_directives`, scrub unexpected/unsupported identifier references inside `ValidationIssue.message`, and verify no silent type/trust promotion turns invalid or unverified output into trusted SOC truth.
  3. Audit `validate_structured_security_analysis` and `LLMRuntimeService.generate_security_analysis` to confirm `schema_valid=True` keeps `semantically_verified=False` and `validated_output=None` when semantic verification fails or errors cleanly.
  4. Add deterministic fixture tests covering malformed JSON, fenced/trailing content, non-finite floats (`NaN`/`Infinity` in strings & dicts), `bool`-as-number rejection, excessive nesting depth (`>32`), all 17 forbidden keys, unexpected/oversized fields, zero-width obfuscated directives (`close_incident`, `ignore previous instructions`), and secret scrubbing in error payloads.
- **Verification Commands (PowerShell):**
  ```powershell
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app tests
  .\.venv\Scripts\python.exe -m pytest tests/test_day86_structured_output_hardening.py tests/test_day83_structured_output_and_rag_reliability.py tests/test_day82_adversarial_llm_security_expansion.py -v --tb=short
  ```
- **Acceptance Criteria:**
  - All invalid/malformed/oversized/deep/non-finite/forbidden structured outputs fail closed with `ok=False`, `validated_output=None`, and bounded redacted error messages.
  - Syntactic/schema conformance never implies `semantically_verified=True` or autonomous remediation capability.
  - Existing Day 12–13 and Days 78–84 API/service contracts remain 100% compatible.

---

### Day 87 — RAG Boundary & Retrieval Integration Hardening `[PROPOSED]`

- **Objective:** Harden tenant-scope enforcement, administrative global-opt-in boundaries, fail-closed payload metadata hygiene, multi-field prompt-injection scanning, delimiter neutralization, and untrusted tagging across `LLMRagContextBoundary`, `RAGRetrievalService`, `ReadOnlyKnowledgeService`, and `QdrantKnowledgeStore`.
- **Target Modules & Tests:**
  - [`backend/app/llm/rag_boundary.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/llm/rag_boundary.py)
  - [`backend/app/knowledge/retrieval.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/retrieval.py)
  - [`backend/app/knowledge/storage.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/storage.py)
  - [`backend/app/knowledge/persistence.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/persistence.py)
  - `backend/tests/test_day87_rag_boundary_tenant_hardening.py` *(new)*
- **Implementation Tasks:**
  1. Audit `LLMRagContextBoundary.retrieve_context` & `build_untrusted_context_block`: ensure invalid/empty/whitespace/traversal `tenant_id` inputs fail closed with structured `RAGRetrievalResult(status=INVALID_QUERY)` instead of raw uncaught validation exceptions, verify `require_tenant_scope=True` default, and confirm `allow_unscoped_global` stays opt-in and audited without overriding explicit mismatched `filters.tenant_id`.
  2. Extend scanning, Bidi/control-char stripping, secret scrubbing, and iterative case-insensitive delimiter neutralization across all serialized chunk metadata identifiers (`chunk_id`, `document_id`, `source_id`, `title`, `external_id`, `mitre_techniques`, `ioc_refs`, `text`) before prompt context block assembly.
  3. Verify `QdrantKnowledgeStore` rejects chunks with missing/mismatched `tenant_id` during scoped retrieval, even if underlying storage returns unfiltered hits, and confirm untrusted/expired/revoked records remain explicitly non-eligible (`treat_as_untrusted_prompt_data=True`).
  4. Add focused fixture/mocked tests covering empty/whitespace/malformed/conflicting tenant IDs, cross-tenant isolation, `allow_unscoped_global` gate behavior, hostile `title`/`external_id`/`source_id`/`ioc_refs`, delimiter obfuscation, and secret redaction without modifying embedding dimensions, Qdrant collections, or `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES`.
- **Verification Commands (PowerShell):**
  ```powershell
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app tests
  .\.venv\Scripts\python.exe -m pytest tests/test_day87_rag_boundary_tenant_hardening.py tests/test_day83_rag_trust_and_tenant_validation.py tests/test_day82_84_central_integration.py -v --tb=short
  ```
- **Acceptance Criteria:**
  - Zero cross-tenant leakage and fail-closed rejection on empty/whitespace/malformed/conflicting tenant IDs.
  - All serialized retrieved text and identifiers are scanned, scrubbed, delimiter-neutralized, and tagged `treat_as_untrusted_prompt_data=True`.
  - No changes to `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES`, or existing Qdrant collections.

---

### Day 88 — Integrated Backend Verification & Closeout `[PROPOSED]`

- **Objective:** Execute full Days 85–88 focused suites, Phase 1–4 regression verification, workstation Ollama capability probes, infrastructure health checks (`backend/verify.py`), static governance audits, and deliver `Day85-88_DJ_Implementation_Report.md`.
- **Target Deliverables:**
  - Updated [`docs/planning/week13/DJ_Week13_Daily_Plan.md`](file:///c:/Users/ACER/Downloads/AutoSOC/docs/planning/week13/DJ_Week13_Daily_Plan.md) *(completion ledger)*
  - [`docs/security/integration/Day85-88_DJ_Implementation_Report.md`](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/integration/Day85-88_DJ_Implementation_Report.md) *(new)*
- **Verification Commands (PowerShell):**
  ```powershell
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests
  .\.venv\Scripts\python.exe verify.py
  ollama --version
  ollama list
  Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -Method Get
  .\.venv\Scripts\python.exe -m pytest tests/test_day85_provider_readiness_hardening.py tests/test_day86_structured_output_hardening.py tests/test_day87_rag_boundary_tenant_hardening.py -v --tb=short
  .\.venv\Scripts\python.exe -m pytest tests -k "llm or rag or retrieval or tenant or mitre or security or sanitization" -q --tb=short
  .\.venv\Scripts\python.exe -m pytest tests -q --tb=short
  git diff --check
  ```
- **Acceptance Criteria:**
  - Zero regressions attributable to Days 85–88; inherited `P2-DAY41-01` and stopped Docker dependencies (`Postgres`/`Redis`/`Qdrant`/`Kafka`) separated cleanly from Days 85–88 outcomes.
  - Every verification output tagged accurately as `LIVE`, `MOCKED`, `FIXTURE`, `STATIC`, or `BLOCKED`.
  - Feature flags disabled (`LLM_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `TI_*=False`), provisional POST routes unmounted (`404` / `44` OpenAPI paths), migrations `001–012` + `014` untouched, zero Phase 5+ imports.

---

## 4. Advisory Plan — Batch 2 (`Days 89–91`) `[PROPOSED — ADVISORY ONLY — DO NOT IMPLEMENT]`

> **Governance Lock:** Days 89–91 below are strictly advisory planning entries aligned with Phase 4 Week 13 objectives. Do **not** implement code, add tests, modify schemas, or activate routes/flags for Days 89–91 during the Days 85–88 execution batch.

### Day 89 — Generative Model Selection & Prompt-Contract Calibration Plan `[PROPOSED — ADVISORY ONLY]`
- **Advisory Scope:** Coordinate Project Owner approval for pulling/evaluating a dedicated local completion model alongside `all-minilm:latest`, establish `num_ctx` / cold-load timeout budgets, and benchmark structured-output schema adherence against real local completion responses without weakening fail-closed semantic validation gates.
- **Prerequisites:** Project Owner model-pull authorization; verified Days 85–88 provider & structured-output hardening on `feature/dj/day85-88`.

### Day 90 — Provisional Endpoint Authorization & RBAC Readiness Plan `[PROPOSED — ADVISORY ONLY]`
- **Advisory Scope:** Prepare formal route-mounting security checklist (RBAC roles, per-tenant Redis rate limits, max request/context bounds, timeout budgets, and OpenAPI parity with Shreyash) for potential future authorization of `POST /api/v1/llm/generate-structured` or `POST /api/v1/llm/context`, keeping provisional endpoints unmounted until Project Owner approval.
- **Prerequisites:** Decision on `LLM_ENABLED` activation criteria and cross-layer review with Pranjal and Shreyash.

### Day 91 — Week 13 Central Integration Readiness & Phase 4 Evaluation Prep `[PROPOSED — ADVISORY ONLY]`
- **Advisory Scope:** Reconcile DJ, Pranjal, and Shreyash Week 13 outputs for central integration, verify live Docker (`Postgres`, `Redis`, `Qdrant`, `Kafka`) + Ollama end-to-end repeatability once Docker is started on the integration host, and document Phase 4 Week 14 transition prerequisites without entering Phase 5.
- **Prerequisites:** Days 85–90 verified deliverables across all developers and running Docker/Ollama integration services.

---

## 5. Risks, Blockers & Approval Gates

| ID | Risk / Gate | Impact | Mitigation / Control |
|---|---|---|---|
| **GATE-P3-01** | Decision `#6` / Migration `013` & Migration `015+` unapproved | Live DB user/TI persistence remains gated | Keep SQL migrations (`001–012` + `014`) strictly untouched |
| **GATE-P4-01** | `LLM_ENABLED=False` & provisional LLM routes unmounted (`404`) | No live LLM generation exposed on HTTP API | Test via `LLMRuntimeService` / DI overrides; never alter defaults |
| **ENV-W13-01** | No generative model installed in workstation Ollama (`all-minilm:latest` only) | Live completion generation `BLOCKED` locally | Use `LIVE` metadata/embedding checks + `MOCKED`/`FIXTURE` generation tests; zero unapproved pulls |
| **ENV-W13-02** | Docker Desktop engine stopped (`Postgres`, `Redis`, `Qdrant`, `Kafka` offline) | Live DB/vector/cache E2E tests `BLOCKED` on host | Record `verify.py` failures accurately as `BLOCKED` and run offline deterministic/mocked suites |
| **P2-DAY41-01** | Inherited Phase 2 concurrent dedup test timing race | Non-blocking full-suite noise if DB/Redis unavailable | Document separately without touching protected Phase 2 modules |

---

## 6. Actual Completion Evidence & Deviations *(Updated per Completed Day)*

- **Day 85 (`49f4a0e`):** `COMPLETED` — Dynamic embedding-only capability zeroing (`OllamaLLMProvider` & `DeterministicFixtureLLMProvider`), `probe_metadata=False` embedding-only fail-closed check in `check_readiness`, `LLMRuntimeService` capability preflight & error-scrubbing defense-in-depth, and `test_day85_provider_readiness_hardening.py` (`28 passed, 2 skipped` across Day 12/78–85 suites; both skips due to absent local generative model).
- **Day 86 (`72dee09`):** `COMPLETED` — Nested non-finite float rejection (`contains_non_finite_number`), sanitized & bounded `unexpected_fields`/`missing_fields`/`validation_errors` without raw failed payload leakage (`structured_output.py`), zero-width/Bidi directive normalization + bool-confidence rejection (`contracts.py`), scrubbed failure DTOs, and `test_day86_structured_output_hardening.py` (`52 passed, 1 skipped` across Day 12/78–86 suites; skip = live Ollama `llama3.2`/Qdrant unavailable).
- **Day 87 (`8990d5a`):** `COMPLETED` — Validated non-blank/control-safe `LLMRagContextRequest.query`, closed filter-level tenant check during `allow_unscoped_global=True`, extended prompt-injection/Bidi/secret/delimiter scanning & sanitization across `source_id`, `document_id`, `chunk_id`, `mitre_tactics`, `mitre_techniques`, and `ioc_refs` + `build_untrusted_context_block()`, and verified `test_day87_rag_boundary_tenant_hardening.py` (`22 passed, 1 skipped` alongside Day 82–86 suites).
- **Day 88 (`fa53ecb` on `feature/dj/day85-88`):** `COMPLETED` — Executed `compileall` (`Exit 0`), `verify.py` (`Exit 1` — Docker Postgres/Redis/Qdrant/Kafka stopped locally -> `BLOCKED`), live Ollama `0.40.21` probes (`INSTALLED_AND_AVAILABLE`, `all-minilm:latest` `384d` `num_ctx=256`, live embedding & completion rejection verified), static governance checks (`44` OpenAPI paths, flags `False`, `13` migrations, `PHASE5_IMPORT_LEAKS=[]`), focused Days 85–87 suite (`14 passed in 11.10s`), consolidated 17-file Day 12–13 / Week 12–13 suite (`139 passed, 5 skipped in 40.07s`), Phase 1–3 + threat-model suite (`250 passed, 10 skipped in 217.12s`), and Phase 3–4 `-k` security suite (`423 passed, 7 failed, 40 skipped in 266.69s` where all `7` failures are Qdrant-offline live checks). Report delivered at [`Day85-88_DJ_Implementation_Report.md`](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/integration/Day85-88_DJ_Implementation_Report.md).
- **Day 89 (`7c6b33a` on `feature/dj/day89-91` from `develop @ 64ca07c`):** `COMPLETED` — Verified `GATE-P4-01` (no Project Owner approval to mount `POST /api/v1/llm/context` or `POST /api/v1/llm/generate-structured`; routes kept `404` across `44` OpenAPI paths and `LLM_ENABLED=False`). Implemented `ProvisionalStructuredGenerateRequest` and pre-mount `build_unmounted_provisional_llm_router()` in `backend/app/api/v1/endpoints/llm.py` (`require_rate_limited_roles(*ANALYST_OR_HIGHER_ROLES)`, server-derived tenant scoping, `action_authorization_granted=False`, secret scrubbing, `CancelledError` propagation) and `backend/tests/test_day89_llm_endpoint_readiness.py` (`4` new tests; `23 passed, 1 skipped in 30.46s`).
- **Day 90 (`e236e54` on `feature/dj/day89-91`):** `COMPLETED` — Added `LLMRuntimeContextTelemetry`, `build_llm_runtime_context_telemetry()`, and `attach_status_context_telemetry()` on `LLMProviderStatusResponse` (`context_consumption_verified=False`, `effective_context_window_tokens <= min(configured, declared, requested)`), wired `requested_context_tokens` and non-sensitive `LLMGenerationResponse.metadata` (`input_char_count`, `output_char_count`, `requested_max_output_tokens`, `truncated_by_finish_reason`, `configured_num_ctx_tokens`), added `summarize_rag_context_budget()` in `backend/app/llm/rag_boundary.py`, and verified `backend/tests/test_day90_context_window_telemetry.py` (`4` new tests including live `all-minilm:latest` reconciliation; `35 passed, 1 skipped in 22.98s`).
- **Day 91 (Closeout on `feature/dj/day89-91`):** `COMPLETED` — Executed full `backend/tests/` regression (`1330 passed, 12 failed, 103 skipped in 1373.82s` — `0` non-infrastructure failures, all `12` failures & `103` skips attributable to offline Docker `Postgres`/`Redis`/`Qdrant`/`Kafka` or absent local `llama3.2*`), focused Day 85–90 suite (`22 passed in 26.58s`), consolidated 16-file LLM/RAG suite (`97 passed, 6 skipped in 38.81s`), `compileall` (`Exit 0`), `verify.py` (`Exit 1` Docker stopped), live Ollama `0.40.21` probes (`INSTALLED_AND_AVAILABLE`, `all-minilm:latest` `384d` `serving_context_length=256` / `bert.context_length=512`), and static governance checks (`44` OpenAPI paths, flags `False`, `13` migrations, `PHASE5_IMPORT_LEAKS=[]`). Closeout report delivered at [`Day89-91_DJ_Implementation_Report.md`](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/integration/Day89-91_DJ_Implementation_Report.md).
