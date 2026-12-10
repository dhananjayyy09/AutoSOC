# AutoSOC — Central Integration & Verification Report: Days 69–70

- **Project:** AutoSOC — Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Phase / Week / Window:** Phase 3 — Threat Intelligence and Knowledge Layer (`Weeks 8–11`, Days `50–77`) | **Week 10 — Days 69–70**
- **Integration Branch & HEAD:** `integration/day69-70...origin/integration/day69-70 [ahead 4]` @ `f75166c` (`merge: Shreyash Day 69-70`)
- **Baseline (`develop`):** `develop` / `origin/develop` / `origin/integration/day69-70` @ `3b7d7b712c2c55f6a1b163c6accd650faa6780e8` (`merge: integrate AutoSOC Day 67-68`)
- **Formal Integration Decision:** **`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**
- **Report Date (UTC):** `2026-12-09T19:40Z`

> [!IMPORTANT]
> Every claim in this report reflects direct source inspection, live infrastructure/API/browser verification, and tests executed on the integrated `integration/day69-70` tree. Evidence classes are kept strictly separated: **`LIVE`** (real `uvicorn :8000`, real `next start :3000`, live PostgreSQL/Redis/Qdrant/Kafka, live Ollama `all-minilm:latest`, and unmocked headless Microsoft Edge CDP), **`MOCKED`**, **`FIXTURE`**, and **`STATIC`**. No unauthorized commits, pushes, merges into `develop`/`main`, resets, cleanups, or protected-file modifications were executed; all central integration fixes remain uncommitted on the shared working tree.

---

## 1. Executive Integration Summary

**Formal Decision: `ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**

Central integration of **Days 69–70** across **DJ** (auth hardening, trusted-proxy rate limiting, `probe_live` & context-window telemetry, Qdrant `ConnectError` non-fallback), **Pranjal** (security audit suite, prompt-injection regression, 72-doc retrieval calibration checks, offline STIX/MITRE verification), and **Shreyash** (frontend context telemetry UI, document chunk metadata parity, read-only `tenant_id` header chrome) succeeded cleanly with **all 3 consolidated integration defects (`DEF-69-01`, `DEF-69-02`, `DEF-69-03`) patched and verified live across backend, Redis, Ollama, and Edge CDP**:

1. **Zero-Conflict Contributor Reconciliation (`integration/day69-70 @ f75166c`):**
   - **Pranjal (`40d0e6c`, merged at `2a95e3f`):** Added [test_day69_70_security_audit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day69_70_security_audit.py) and `Day69-70_Pranjal_Implementation_Report.md`.
   - **DJ & Shreyash Handoff (`5ab1757` on `origin/feature/shreyash/day69-70`, merged at `f75166c`):** Reconciled cleanly across `18` files covering DJ's backend hardening/telemetry (`config.py`, `rate_limit.py`, `auth/security.py`, `knowledge/contracts.py`, `embeddings.py`, `persistence.py`, `endpoints/knowledge.py`, `storage.py`, `test_day69_70_auth_context_and_reliability.py`, DJ report) and Shreyash's frontend context diagnostics, chunk metadata parity, and tenant badge (`types/index.ts`, `lib/api.ts`, `sidebar.tsx`, `top-nav.tsx`, `embedding-provider-diagnostics-panel.tsx`, `knowledge-document-detail-panel.tsx`, `day69-70-context-diagnostics-and-parity.test.tsx`, Shreyash report).
2. **Central Integration Security Fixes Implemented (Uncommitted on Working Tree):**
   - **`DEF-69-01` (Missing-Tenant Fail-Closed Enforcement):** Added `GLOBAL_TENANT_SCOPE_ROLES = frozenset({AuthRoleEnum.ADMIN, AuthRoleEnum.SERVICE})` in [rbac.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/rbac.py) and `_forbid_missing_principal_tenant` across `/api/v1/knowledge/documents`, `/api/v1/knowledge/documents/{document_id}`, and `/api/v1/knowledge/retrieve` in [knowledge.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/endpoints/knowledge.py). Non-global principals missing `tenant_id` now fail closed with **HTTP `403`** + `authz.deny` (`"reason": "missing_principal_tenant"`), while syntax/SQLi query validation retains `422` ordering and authorized `ADMIN`/`SERVICE` principals preserve global access. Updated `6` pre-tenant mock test fixtures (`tenant_id="default"` / `"tenant-a"`).
   - **`DEF-69-02` (Unified Cross-Alias Login Lockout):** Updated `LocalJwtAuthService.authenticate` in [service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/service.py) to resolve `acct` before lockout lookup and bind throttling onto `lockout_subject = f"uid:{acct.user_id}" if acct is not None else f"ident:{identifier}"`, closing the `username`-vs-`email` alias split while preserving uniform `401`/`429` anti-enumeration responses.
   - **`DEF-69-03` (Audit Log Server-Derived `tenant_id` Continuity):** Emitted server-derived `"tenant_id"` (never caller headers) on `auth.login_succeeded`, `auth.login_denied` (when resolved), `auth.refresh_succeeded`, `auth.refresh_denied`, `auth.logout`, `authz.deny`, and `rate_limit.exceeded` across [service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/service.py), [rbac.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/rbac.py), and [rate_limit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/rate_limit.py).

---

## 2. Git Preflight, Branch Ancestry, and Uncommitted Reconciliation Inventory (`STATIC`)

| Git Inspection Item | Observed State |
|---|---|
| **Current Branch & Upstream** | `integration/day69-70...origin/integration/day69-70 [ahead 4]` |
| **Current `HEAD`** | `f75166c` (`merge: Shreyash Day 69-70`) |
| **Baseline `develop` / `origin/develop`** | `3b7d7b712c2c55f6a1b163c6accd650faa6780e8` (`merge: integrate AutoSOC Day 67-68`) |
| **Pranjal Source & Merge** | `40d0e6c` (`origin/feature/pranjal/day69-70`, `feature/pranjal/day69-70`) -> merged cleanly at `2a95e3f` (`2` files) |
| **DJ / Shreyash Shared Handoff Merge** | `5ab1757` (`origin/feature/shreyash/day69-70`) -> merged cleanly at `f75166c` (`18` files) |
| **Uncommitted Working-Tree State** | `11` modified files (`300 insertions(+), 40 deletions(-)`), `git diff --check` Exit `0` |

**Uncommitted Central Reconciliation & Regression Diff (`git diff --stat`):**
- Backend source (`4` files): [knowledge.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/endpoints/knowledge.py) (`+37`), [rbac.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/rbac.py) (`+8`), [service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/service.py) (`45` changed lines), [rate_limit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/rate_limit.py) (`6` changed lines)
- Backend tests (`7` files): [test_day69_70_security_audit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day69_70_security_audit.py) (`233` additions/updates), [test_day59_60_retrieval_isolation_correlation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day59_60_retrieval_isolation_correlation.py) (`4` changed lines), [test_day54_55_central_integration.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day54_55_central_integration.py) (`+1`), [test_day54_55_persistence_readiness_and_knowledge_api.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day54_55_persistence_readiness_and_knowledge_api.py) (`3` changed lines), [test_day56_week8_security_calibration.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day56_week8_security_calibration.py) (`+1`), [test_day57_58_embedding_knowledge_reconciliation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day57_58_embedding_knowledge_reconciliation.py) (`+1`), [test_day57_58_embedding_rag_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day57_58_embedding_rag_security.py) (`+1`)
- Frontend source & tests: Zero additional edits required on top of `f75166c` (`consumeAuthAccessTokenForLogout()` preserved cleanly).

---

## 3. Phase 3 Governance, Scope Lock, and Migration `013` Gate Review (`STATIC`)

Verified via direct `git diff`, runtime introspection, and static code scan:

| Governance Check | Observed Result |
|---|---|
| **Protected Governance Paths** | `0` diffs vs. `develop` on `ChangeLog.md`, `Decisions.md`, `Flow.md`, `docs/research/`, and `backend/app/db/migrations/` |
| **SQL Migrations & ORM Tables** | `12` SQL migrations (`backend/app/db/migrations/*.sql`); `12` ORM tables (`Base.metadata.tables`) |
| **Mounted OpenAPI Paths** | `44` paths on `main:app` (no unapproved Phase 4+ endpoints added) |
| **Default Feature Flags (`Settings(_env_file=None)`)** | `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `LLM_ENABLED=False`, `RATE_LIMIT_TRUST_PROXY_HEADERS=False` |
| **Retrieval Threshold & MITRE Bounds** | `RAGQueryRequest.min_score` default = `None`; MITRE offline catalog = `14` tactics (`MITRE_ENTERPRISE_TACTICS`) and `64` curated techniques (`DEFAULT_MITRE_TECHNIQUE_FIXTURES`) |
| **Phase 4+ Code Scan (`backend/app/**/*.py`)** | `5` docstring/comment/schema matches (`models.py:160`, `result_service.py:141`, `schemas.py:134`, `embeddings.py:6`, `knowledge_contracts.py:493`), `0` runtime LangGraph/AutoGen/CrewAI/Neo4j/SHAP/SOAR/OpenAI code |
| **Migration `013` Governance Gate (`contracts.py:179–210`)** | `MIGRATION_013_SPEC` remains strictly non-executable and unapproved (`0` Migration `013`/`014+` DDL created or executed). **Schema Gap Retained:** `MIGRATION_013_SPEC["users"]` still does not declare a `tenant_id` column (and `audit_logs` carries `tenant_id` inside redacted `details` JSONB rather than as a dedicated column). Operator bootstrap accounts continue safely via `scrypt`-hashed `AUTH_BOOTSTRAP_USERS_JSON` pending Decision #6 / Project Owner authorization. |

---

## 4. Cross-Developer Reconciliation Matrix (`STATIC` + `LIVE` + `MOCKED`)

| Developer | Integrated Source | Scope Reconciled | Verification Outcome & Notes |
|---|---|---|---|
| **DJ** | `5ab1757` (handoff commit) + central `DEF` patches | Auth hardening, trusted-proxy rate limiting, `probe_live` & context-window telemetry (`512` vs `256`), Qdrant `ConnectError` non-fallback | **Verified (`LIVE` + `MOCKED`):** `test_day69_70_auth_context_and_reliability.py` passed (`5/5` in focused suite); `DEF-69-01`/`02`/`03` audit hardening applied centrally and live-verified against `uvicorn` + Ollama + Redis. |
| **Pranjal** | `40d0e6c` -> `2a95e3f` + updated `test_day69_70_security_audit.py` | Security audit matrix (`401`/`403`/`422`/`429`), prompt-injection regression, proxy spoofing tests, offline STIX/MITRE verification | **Verified (`LIVE` + `MOCKED` + `FIXTURE`):** Reconciled old `200` `DEF-69-01` expectation to fail-closed `403`, added global `ADMIN`/`SERVICE` tests, alternating `username`/`email` lockout tests (`DEF-69-02`), and full audit `tenant_id` assertions (`DEF-69-03`). |
| **Shreyash** | `5ab1757` (handoff commit) | `EmbeddingProviderDiagnosticsPanel` context window cards (`declared`, `runtime num_ctx`, `configured`, `effective`), chunk metadata parity, read-only `tenant: <id>` badge in TopNav/Sidebar | **Verified (`STATIC` + `MOCKED` + `LIVE`):** `tsc`, `eslint`, Jest (`57/57` suites / `557/557` tests), `next build` (`18/18` routes), and unmocked Edge CDP confirmed `tenant: tenant-alpha` header badge, zero token leakage in storage/cookies, and `consumeAuthAccessTokenForLogout()` atomic revocation. |

---

## 5. Consolidated Defect Register & Technical Discrepancies

| Defect / Finding ID | Severity | Affected Modules | Root Cause & Reconciliation Action | Verification Status |
|---|---|---|---|---|
| **`DEF-69-01`** | **High** | [rbac.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/rbac.py), [knowledge.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/endpoints/knowledge.py) | Non-global principals with `tenant_id=None` passed RBAC on `GET /documents`, `GET /documents/{document_id}`, and `POST /retrieve`. Fixed via `GLOBAL_TENANT_SCOPE_ROLES = {ADMIN, SERVICE}` and `_forbid_missing_principal_tenant` returning `403` + `authz.deny` (`"reason": "missing_principal_tenant"`) while preserving `422` validation precedence and `200` global admin/service scope; updated `6` obsolete pre-tenant mock fixtures. | **FIXED & LIVE-VERIFIED** (`403/403/403` vs `200` admin in live E2E + unit/audit tests) |
| **`DEF-69-02`** | **Medium** | [service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/service.py) | `LocalJwtAuthService.authenticate` throttled by raw login identifier, allowing `username` vs `email` alias alternation to double attempts before lockout. Fixed by resolving `acct` before `check_locked` and unifying key to `uid:{acct.user_id}` (`ident:{identifier}` fallback when unknown), preserving identical `401`/`429` anti-enumeration responses. *(Note: `find_by_login` intentionally matches `email` field when `email` is provided and `username` field when `username` is provided per `AuthLoginRequest`.)* | **FIXED & LIVE-VERIFIED** (`401` username -> `401` email -> `429 Retry-After: 60` -> `429` on valid password) |
| **`DEF-69-03`** | **Low–Medium** | [service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/service.py), [rbac.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/rbac.py), [rate_limit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/rate_limit.py) | Auth, RBAC, and authenticated rate-limit audit logs lacked server-derived `tenant_id`. Added `tenant_id` (exclusively from server principal/account store, never caller headers) across `auth.login_*`, `auth.refresh_*`, `auth.logout`, `authz.deny`, and `rate_limit.exceeded` (`authenticated_user`). | **FIXED & REGRESSION-VERIFIED** (`test_day69_70_security_audit.py`) |
| **`ENV-69-01`** | **Info (Host Diff)** | Central Host vs DJ/Shreyash Reports | DJ/Shreyash reported Docker stopped on their individual machines; on the central integration host, all `4` Docker backing services (`Postgres`, `Redis`, `Qdrant`, `Kafka`) and Ollama (`all-minilm:latest`) are running live. `nomic-embed-text:latest` (`768d`) remains absent on this host (`768d` mismatch validated via mocked tests). | **VERIFIED (`LIVE` + `MOCKED`)** |

---

## 6. Infrastructure, Ollama Runtime Telemetry, and Verification Execution Summary

### 6.1 Live Infrastructure & Ollama Verification (`LIVE`)

- **`backend/verify.py` (Post-Tests):** `Postgres: True (115.48ms)` | `Redis: True (1.03ms)` | `Qdrant: True (8.38ms)` | `Kafka: True (2.5ms)` (pre-edit baseline check: `74.92ms / 0.95ms / 6.14ms / 2.34ms`).
- **Post-Test Hygiene:** Cleaned leftover ephemeral collection `autosoc_day58_rec_8b38a2a457` -> verified **`0` Qdrant collections** (`[]`); verified **`0` leftover listeners** on ports `3000`, `8000`, and `9229`.
- **Ollama Host Status:** **`INSTALLED_AND_AVAILABLE`** (`ollama version is 0.40.21`), `all-minilm:latest` (`digest=1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef`, `45,960,996` bytes, `bert.embedding_length=384`, `bert.context_length=512`, `parameters: "num_ctx                        256"`), `llama3.2:latest` (`2,019,393,189` bytes, `3072d`, untouched).
- **Live `?probe_live=true` Endpoint Response (`uvicorn :8000` + `local_ollama`):** `status="compatible"`, `provider="local_ollama"`, `model="all-minilm:latest"`, `expected_dimension=384`, `actual_dimension=384`, `compatible=true`, `verified_via_live_probe=true`, `declared_context_window_tokens=512`, `model_context_window_tokens=512`, `runtime_num_ctx_tokens=256`, `configured_num_ctx_tokens=null`, `effective_context_window_tokens=256`.

### 6.2 Verification Execution Table

| Check / Suite | Scope & Timing Relative to Edits | Evidence Class | Exact Observed Result | Exit |
|---|---|---|---|---|
| **Reconciled Day 54–58 & 69–70** (`task-13697`) | `app/` fixes + `5` Week-8 mock updates + `test_day69_70_*.py` (post all `app/` edits) | `LIVE` + `MOCKED` | `compileall` Exit `0`; **`65 passed, 78 warnings in 42.67s`** | `0` |
| **Full Backend Suite** (`task-13772`) | All `backend/tests/` (`1,217` items, incl. Day 35 Kafka & Day 40–41 PG/Kafka, post all `app/` edits) | `LIVE` + `MOCKED` + `FIXTURE` | **`1,216 passed, 1 failed, 0 skipped, 1431 warnings in 1773.22s (0:29:33)`** *(sole failure: obsolete `viewer1` without `tenant_id` in `test_day59_60_retrieval_isolation_correlation.py:1754`)* | `1` (triaged & fixed) |
| **Repaired Day 59–60 + Day 69–70 Suite** (`task-13796`) | Post-final edit (`test_day59_60_retrieval_isolation_correlation.py:1751` + both `test_day69_70_*.py`) | `LIVE` + `MOCKED` + `FIXTURE` | `compileall` Exit `0`; **`17 passed, 0 failed, 0 skipped, 9 warnings in 26.35s`** | `0` |
| **Frontend Static & Jest** (`task-13631`) | Full `frontend/` post-merge `f75166c` (no frontend files edited afterward) | `STATIC` + `MOCKED` | `tsc --noEmit` (`0`), `npm run lint` (`0`), Jest **`57/57` suites / `557/557` tests (`100.129s`)**, `next build` **`18/18` routes** | `0` |
| **Unmocked Live Cross-Layer Edge CDP E2E** (`task-13766`) | Real `uvicorn :8000`, live Redis/PG/Qdrant/Ollama, real `next start :3000`, headless Edge CDP (`day69_70_live_e2e_integration.mjs`) | `LIVE` | Exited `0` in `36s`; `DEF-69-01` `403/403/403` vs `200` admin; `DEF-69-02` `401/401/429/429` (`Retry-After: 60`); `?probe_live=true` `512/256/256`; `storage={0,0,0}`; `headerHasTenantBadge=true`; `6/6` viewports `overflow=false`; logout `200` (`hasBearer=true`); Redis `auth:revoked:jti:*="1"`; replay `401`; `directOllamaCalls=0`; `consoleErrors=0`; `pageErrors=0` | `0` |

*(Note: All backend `DeprecationWarning` messages are external `httpx._content.py:204` warnings inside `qdrant-client`.)*

---

## 7. Cross-Layer Integration Acceptance Matrix (`INT-01`..`INT-24`)

| ID | Area / Acceptance Gate | Evidence Class | Verified Outcome | Status |
|---|---|---|---|---|
| **`INT-01`** | Git baseline & clean 3-developer merge reconciliation | `STATIC` | `integration/day69-70 @ f75166c` atop `develop @ 3b7d7b7`, merging `40d0e6c` (`2a95e3f`) & `5ab1757` (`f75166c`) with `0` conflicts; `11` uncommitted fix files tracked cleanly. | **PASS** |
| **`INT-02`** | Protected governance files & Migration `001`–`012` immutability | `STATIC` | `0` diffs on `ChangeLog.md`, `Decisions.md`, `Flow.md`, `docs/research/`, and `backend/app/db/migrations/`; `12` SQL migrations, `12` ORM tables. | **PASS** |
| **`INT-03`** | Phase 3 fail-closed defaults & Phase 4+ boundary lock | `STATIC` | `Settings(_env_file=None)` keeps `TI_*`, `KNOWLEDGE_RAG_ENABLED`, `LLM_ENABLED`, `RATE_LIMIT_TRUST_PROXY_HEADERS` = `False`; `0` runtime Phase 4+ code. | **PASS** |
| **`INT-04`** | JWT signature, issuer/audience/exp/jti & user-store revalidation | `LIVE` + `MOCKED` | `test_day69_jwt_user_store_tenant_and_role_revalidation` & `test_day69_70_auth_contract_scrypt_jwt_claims_and_secret_hygiene` `PASSED`; live `/auth/login` -> `/auth/me` -> `/auth/logout` verified. | **PASS** |
| **`INT-05`** | Missing `tenant_id` fail-closed (`DEF-69-01`) | `LIVE` + `MOCKED` | Non-global principal missing `tenant_id` returns **`403`** across `/documents`, `/documents/{id}`, `/retrieve`; `ADMIN`/`SERVICE` retains global scope (`200`); `422` validation order preserved. | **PASS** |
| **`INT-06`** | Unified username/email login lockout (`DEF-69-02`) | `LIVE` + `MOCKED` | Alternating `analyst_beta` / `beta@autosoc.local` shares `uid:{user_id}` counter -> **`429 Retry-After: 60`**, blocking even valid password until expiry. | **PASS** |
| **`INT-07`** | Audit `tenant_id` continuity & secret redaction (`DEF-69-03`) | `MOCKED` | Server-derived `tenant_id` emitted across `auth.*`, `authz.deny`, `rate_limit.exceeded`; credentials/tokens remain `[REDACTED]`. | **PASS** |
| **`INT-08`** | Trusted-proxy CIDR filtering & fail-closed header parsing | `MOCKED` | `RATE_LIMIT_TRUST_PROXY_HEADERS=False` default ignores spoofed `X-Forwarded-For`; IPv4/IPv6/mapped canonicalization verified in `test_day69_trusted_proxy_config_and_ip_canonicalization`. | **PASS** |
| **`INT-09`** | Protected route RBAC (`401` vs `403` vs `422`) | `LIVE` + `MOCKED` | Unauth -> `401`; `READ_ONLY` accessing `/retrieve` -> `403`; spoofed `X-Tenant-ID`/`X-Role`/`filters.tenant_id` rejected fail-closed (`422`). | **PASS** |
| **`INT-10`** | Live browser atomic Sign Out & Redis JTI revocation | `LIVE` | Browser Sign Out dispatches `POST /api/v1/auth/logout -> 200 (hasBearer=true)`, writes `auth:revoked:jti:*="1"`, replay returns `401`. | **PASS** |
| **`INT-11`** | Frontend strict in-memory token storage & `/login` safety | `LIVE` | Browser storage check verified `{localLen: 0, sessionLen: 0, cookieLen: 0}`; History Back after logout stays on `/login`. | **PASS** |
| **`INT-12`** | Frontend header `tenant_id` passive display parity | `LIVE` + `MOCKED` | TopNav/Sidebar displays server-verified `tenant: tenant-alpha` (`headerHasTenantBadge=true`) with zero tenant-switching mutation controls. | **PASS** |
| **`INT-13`** | Backend context-window reconciliation (`512` vs `256`) | `LIVE` + `MOCKED` | `declared_context_window_tokens=512`, `runtime_num_ctx_tokens=256`, `effective_context_window_tokens=256` verified via unit tests and live `?probe_live=true`. | **PASS** |
| **`INT-14`** | Malformed context metadata & non-numeric rejection | `MOCKED` | Out-of-range/bool/non-int context telemetry rejected fail-closed (`test_day69_context_window_reconciliation_and_malformed_metadata_guards` + frontend guards). | **PASS** |
| **`INT-15`** | Live Ollama `all-minilm:latest` `384d` compatibility & `probe_live` | `LIVE` | `all-minilm:latest` (`384d`) live-verified (`verified_via_live_probe=true`); `nomic-embed-text:latest` (`768d`) absent on host (`768d` mismatch covered in tests). | **PASS WITH LIMITATION** |
| **`INT-16`** | Frontend `EmbeddingProviderDiagnosticsPanel` context telemetry & UX | `STATIC` + `MOCKED` | Renders declared/runtime/effective token cards cleanly (`day69-70-context-diagnostics-and-parity.test.tsx`); `directOllamaCalls=0` live. | **PASS** |
| **`INT-17`** | Frontend document chunk metadata parity | `MOCKED` | `KnowledgeDocumentDetailPanel` preserves backend `chunk_size_chars`, `chunk_overlap_chars`, `total_chunks`, and provenance without client fabrication. | **PASS** |
| **`INT-18`** | Qdrant `ConnectError` non-fallback & cancellation propagation | `MOCKED` | `test_day69_qdrant_connect_error_skips_redundant_rest_fallback_and_cancel` confirms redundant REST fallback skipped on `ConnectError` and `CancelledError` preserved. | **PASS** |
| **`INT-19`** | Tenant isolation & trust/lifecycle exclusion across Qdrant/PG | `LIVE` + `MOCKED` | `0` cross-tenant, expired, revoked, or untrusted leaks in Day 57–70 live Qdrant retrieval tests and Day 67–68 `72`-doc benchmark (`RAGQueryRequest.min_score` remains `None`). | **PASS WITH LIMITATION** |
| **`INT-20`** | Prompt-injection regression (`D65-04`) & untrusted containment | `MOCKED` | Expanded positive/negative normalization vectors pass with `is_untrusted_data=True` invariant preserved; regex detection remains non-exhaustive secondary defense. | **PASS WITH LIMITATION** |
| **`INT-21`** | Offline Signed-STIX 2.1 (`D65-07`) & MITRE (`14`/`64`) bounds | `FIXTURE` + `STATIC` | JCS/X.509 negative vectors fail closed; MITRE remains bounded offline at `14` tactics / `64` techniques with zero external feed polling. | **PASS WITH LIMITATION** |
| **`INT-22`** | Migration `013` governance freeze & schema audit | `STATIC` | `0` DDL executed; noted `MIGRATION_013_SPEC["users"]` still lacks `tenant_id` column ahead of Decision #6 review. | **PASS WITH LIMITATION** |
| **`INT-23`** | Frontend static, Jest (`57/57` / `557/557`), build (`18/18`) & 6-viewport Edge E2E | `STATIC` + `MOCKED` + `LIVE` | Zero TypeScript/ESLint/Jest/build/console/page/overflow errors across viewports `1440..375`. | **PASS** |
| **`INT-24`** | Day 35 Kafka, Day 40–41 concurrency & full Phase 1–3 regression continuity | `LIVE` + `MOCKED` + `FIXTURE` | Full pre-test-fix run `1,216/1,217` (all Day 35/40/41 & 1,216 Phase 1–3 tests passed; sole `test_day59_60` mock `viewer1` failure repaired & verified `17/17`). | **PASS WITH LIMITATION** |

---

## 8. Remaining Documented Limitations & Day 71–72 Advisory

1. **Pre-Commit Reconciliation State:** The `11` central integration fix files remain uncommitted on `integration/day69-70`; `develop` still points at Day 67–68 (`3b7d7b7`) until Project Owner authorization to commit/promote.
2. **Migration `013` / Decision #6 `tenant_id` Gap:** Operator provisioning remains config-driven (`AUTH_BOOTSTRAP_USERS_JSON`), and `MIGRATION_013_SPEC["users"]` still omits `tenant_id` pending formal schema sign-off.
3. **Host Embedding Model Coverage & Experimental Calibration Bounds:** Central host has `all-minilm:latest` (`384d`, `num_ctx 256`); `nomic-embed-text` (`768d`) is not installed locally. Production `RAGQueryRequest.min_score` remains `None`; MITRE offline catalog stays bounded (`14`/`64`), and STIX 2.1 verification (`D65-07`) remains offline specification only.
4. **Full 1,217-Test Re-Run After Single-Mock Test Fix (`test_day59_60_retrieval_isolation_correlation.py:1751`):** `1,216/1,217` passed after all production code changes (`task-13772`), and adding `tenant_id="tenant-a"` to mock `viewer1` passed all `17/17` tests across the repaired Day 59–60 & Day 69–70 suites (`task-13796`).
5. **Day 71–72 (Week 11 Kickoff) Advisory (Pending PO Authorization):**
   - Authorize commit/merge of `integration/day69-70` (including `DEF-69-01`, `DEF-69-02`, `DEF-69-03`) to `develop`.
   - Reconcile `tenant_id` into `MIGRATION_013_SPEC["users"]` ahead of any Decision #6 / Week 11 PostgreSQL operator schema execution.
   - Maintain strict Phase 3 freeze until Day 77 closeout before introducing Phase 4 reasoning/LangGraph/Neo4j/SOAR capabilities.
