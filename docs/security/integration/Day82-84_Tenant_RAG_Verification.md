# AutoSOC — Days 82–84 Tenant Isolation & RAG Verification Report

**Branch:** `integration/day82-84`  
**Scope:** Central reconciliation of `SEC-D83-01` (`RAGRetrievalService` & `ReadOnlyKnowledgeService` strict tenant defaults) and `SEC-D83-02` (non-null whitespace/`..` `filters.tenant_id` HTTP `422` rejection), plus full Phase 3 & Phase 4 RAG verification (`LIVE` + `FIXTURE` + `MOCKED`).

---

## 1. Tenant Isolation Reconciliations (`SEC-D83-01` & `SEC-D83-02`)

### 1.1 `SEC-D83-01` (`MEDIUM-HIGH`) — Production & Direct Service Default Flipped to `require_tenant_scope=True`
- **Audit of Production & Test Call Sites:**
  - Inspected all production call sites (`backend/app/llm/rag_boundary.py`, `backend/app/knowledge/persistence.py`, `backend/app/api/v1/endpoints/knowledge.py`, `backend/app/threat_intelligence/correlation.py`) and all `85` `RAGRetrievalService(...)` calls across `backend/tests/` (`51` legacy test lines omitted `tenant_id` or `require_tenant_scope`).
  - Verified that `ReadOnlyKnowledgeService.__init__` (`persistence.py:1557`) previously instantiated `RAGRetrievalService(...)` without `require_tenant_scope=True`, leaving direct `ReadOnlyKnowledgeService().retrieve_chunks(...)` calls open unless explicit flags were passed.
- **Central Fix Applied:**
  1. [`backend/app/knowledge/retrieval.py`](../../../backend/app/knowledge/retrieval.py): Flipped `RAGRetrievalService.__init__(..., require_tenant_scope: bool = True)` default to **`True`**; added explicit warning logging whenever an intentionally permitted unscoped global lookup runs (`allow_unscoped_global=True` or explicit `require_tenant_scope=False`).
  2. [`backend/app/knowledge/persistence.py`](../../../backend/app/knowledge/persistence.py): Added `require_tenant_scope: bool = True` default to `ReadOnlyKnowledgeService.__init__`, forwarded it into `self._retrieval_service`, and enforced `self._require_tenant_scope` inside `retrieve_chunks(...)`.
  3. [`backend/app/api/v1/endpoints/knowledge.py`](../../../backend/app/api/v1/endpoints/knowledge.py#L607-L614): Updated `POST /api/v1/knowledge/retrieve` so Admin-role unscoped global calls (`principal_tenant is None` permitted only for `GLOBAL_TENANT_SCOPE_ROLES`) pass intentional `allow_unscoped_global=True` when supported by `service.retrieve_chunks`.
  4. [`backend/app/threat_intelligence/correlation.py`](../../../backend/app/threat_intelligence/correlation.py#L2335-L2341): Forwarded `tenant_id` to `call_fn(request, **call_kwargs)` via signature check when non-`None`.
  5. **Preserved Phase 3 Tests Without Security Weakening:** Updated historical Phase 3 unit-test fixtures across 11 Phase 3 files (`test_day50_51`..`test_day61_62`, plus `test_day80_rag_grounding_evaluation.py:834` unscoped-caller test) to supply their fixture `tenant_id` (`"default"` / `"tenant-alpha"` / `"tenant_alpha"`) where tenant-scoped docs exist, or explicit `require_tenant_scope=False` on historical unscoped global-document (`tenant_id=None`) fixtures, and updated `test_day83_rag_trust_and_tenant_validation.py:346` to assert the reconciled `require_tenant_scope=True` default. Zero test assertions were weakened.
- **Status:** **`FIXED_AND_VERIFIED`** (`87 passed, 0 failed, 0 skipped` in `task-14713` + `5/5` in `test_day82_84_central_integration.py`).

### 1.2 `SEC-D83-02` (`LOW`) — Strict Blank/Whitespace & Consecutive-Dot `filters.tenant_id` Rejection
- **Root Cause on Merged Tip:** `RAGMetadataFilter._validate_safe_id` in `backend/app/knowledge/contracts.py:782` returned `None` whenever `not value.strip()` and validated only `_SAFE_ID_RE` (`..` permitted inside `[a-z0-9._:-]`).
- **Central Fix Applied:** Separated `@field_validator("tenant_id")` inside [`contracts.py`](../../../backend/app/knowledge/contracts.py#L789-L797) delegating non-`None` values to `validate_strict_tenant_id(value, allow_none=False)` (converting `KnowledgeValidationError` to `ValueError` for FastAPI HTTP `422`), while preserving `None` (`null`) as valid optional omission and keeping `"source_id"` backward-compatible.
- **Verified Cases:** `null` (accepted), `""` (HTTP `422`), `"   "` (HTTP `422`), `"bad..tenant"` (HTTP `422`), `"Tenant_Alpha"` (normalized `"tenant_alpha"`), cross-tenant mismatch (`tenant_beta` under `tenant_alpha` -> HTTP `422` / `tenant_scope_conflict`), rogue backend leak (`ERROR` `tenant_isolation_violation`, `chunks=[]`).
- **Status:** **`FIXED_AND_VERIFIED`**

---

## 2. Deterministic & Live Qdrant / Ollama RAG Verification

| Test / Benchmark Scope | Configuration & Threshold Posture | Observed Metrics & Invariants | Evidence Tag |
|---|---|---|---|
| **Phase 3 Strict-Tenant Sweep (`12` Phase 3 suites + `test_day83_rag_trust_and_tenant_validation.py`)** (`task-14713`) | `RAGRetrievalService(require_tenant_scope=True)` & `ReadOnlyKnowledgeService(require_tenant_scope=True)` | **`87 passed, 0 failed, 0 skipped`** in `260.87s` (`0:04:20`) | `LIVE` + `FIXTURE` + `MOCKED` |
| **Deterministic 16-Case Grounding & Attribution + 76-Doc Live Qdrant/Ollama (`all-minilm:latest`) Suite** (`test_day80_rag_grounding_evaluation.py` inside `task-14728`) | `min_score=None`, `KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED=True`, `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES` untouched | **`3/3 passed`**: deterministic `1.0` expectation match / `0` cross-tenant leaks + live 76-doc benchmark with temp Qdrant cleanup | `LIVE` + `FIXTURE` |
| **Day 83 Isolated Live Qdrant (`all-minilm:latest`, 33 docs / 38 chunks)** (`test_day83_rag_trust_and_tenant_validation.py`) | Production thresholds untouched; temp collection deleted in `finally` | `precision@1=0.80`, `precision@3=0.80`, `mrr=0.80`, `0` cross-tenant leaks, `0` lifecycle/untrusted leaks, `0` zero-rel FPs | `LIVE` + `FIXTURE` |
| **Consolidated Reconciled Matrix** (`test_day82_84_central_integration.py` `task-14760`) | Temporary Qdrant collection (`central_day82_84_*`) deleted in `finally`; live `all-minilm:latest` + `llama3.2:1b` | **`5/5 passed in 38.72s`**: strict tenant defaults, HTTP 422 blank filters, live RAG->LLM security gate, `0` unscanned metadata or delimiter leaks | `LIVE` + `FIXTURE` + `STATIC` |
