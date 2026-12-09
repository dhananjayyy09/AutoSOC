# AutoSOC — Day 69–70 DJ Implementation Report

- **Project:** AutoSOC — Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Owner / Role:** DJ *(Backend Architecture, Persistence Readiness, Authentication Infrastructure, Qdrant/Ollama Reliability & Backend Integration)*
- **Roadmap Scope:** Immutable 36-Week / 11-Phase Roadmap -> **Phase 3: Threat Intelligence and Knowledge Layer** (`Weeks 8–11`, Days `50–77`) -> **Week 10 — Days `69–70`** *(Post-Day 67–68 accepted central integration)*
- **Report Date:** `2026-12-09`

> [!IMPORTANT]
> Every claim, file path, symbol name, test count, command exit code, and JSON payload below reflects direct inspection and execution against `c:\Users\ACER\Downloads\AutoSOC` in this session. Live host **Ollama `0.40.21`** (`127.0.0.1:11434`, `all-minilm:latest`) was verified live; local Docker services (**PostgreSQL**, **Redis**, **Qdrant**, **Kafka**) were stopped on the host (`dockerDesktopLinuxEngine` unavailable), and all dependent checks are strictly separated into `LIVE_OLLAMA`, `MOCKED`/`UNIT`, and `BLOCKED_DOCKER_STOPPED` categories. Zero commits, pushes, merges, resets, migrations, or unauthorized route mounts were executed.

---

## 1. Starting Git State

- **Workspace Root:** `c:\Users\ACER\Downloads\AutoSOC`
- **Starting `git status --short --branch`:**
  ```text
  ## develop...origin/develop
   M frontend/src/app/(dashboard)/layout.tsx
   M frontend/src/features/auth/protected-route-guard.tsx
  ```
- **Starting `git diff --ignore-cr-at-eol --stat`:** Empty (`0` semantic diffs; the two modified frontend files differed solely by LF/CRLF line endings and were preserved untouched).
- **Staged Changes:** `0` (`git diff --cached --stat` empty).
- **Untracked Files at Start:** `0`.
- **Remotes Configured:** `origin` -> `https://github.com/dhananjayyy09/AutoSOC.git` (fetch & push).
- **Protected Governance Files Touched:** `0` (`ChangeLog.md`, `Decisions.md`, `Flow.md`, `docs/security/weekly-plans/*`, `backend/app/db/migrations/001..012*.sql`, and `backend/app/api/v1/router.py` untouched).

---

## 2. Exact Branch and Commit

- **Current Branch:** `develop` tracking `origin/develop`
- **Current `HEAD`:** `3b7d7b712c2c55f6a1b163c6accd650faa6780e8` (`merge: integrate AutoSOC Day 67-68`)
- **Ancestry Verified (`git log --oneline --decorate --graph -20` & `git diff origin/integration/day67-68 develop`):**
  - `3b7d7b7` cleanly integrates `origin/integration/day67-68` (`8a796e7`, `merge: integrate Day 67-68 feature branches`), which reconciles:
    - `b070677` (`cad9868`, `origin/feature/dj/day67-68`)
    - `555576f` (`db5cf6f`, `origin/feature/pranjal/day67-68`)
    - `ba16bda` (`26fcc52`, `feature/shreyash/day67-68`, `origin/feature/shreyash/day67-68`)
    - plus the Day 67–68 integration reconciliation fixes (`consumeAuthAccessTokenForLogout()` verified present in `frontend/src/lib/api.ts:432`).
  - Zero divergence between `origin/integration/day67-68` and `develop @ 3b7d7b7` (`git diff --stat origin/integration/day67-68 develop` empty).
- **Git Restrictions Observed:** Zero `git reset --hard`, `git clean`, branch switches, force-pushes, commits, pushes, or merges into `develop`/`main`. Temporary DJ/Shreyash handoff respected.

---

## 3. Existing Uncommitted Work Discovered

1. **At Preflight (Preserved Untouched):**
   - `frontend/src/app/(dashboard)/layout.tsx` (CRLF/LF line-ending difference only)
   - `frontend/src/features/auth/protected-route-guard.tsx` (CRLF/LF line-ending difference only)
2. **Concurrent Frontend Additions Appearing During Session on Shared Working Tree (Preserved Untouched):**
   - `frontend/src/components/layout/sidebar.tsx` (`+5` lines)
   - `frontend/src/components/layout/top-nav.tsx` (`13` changed lines)
   - `frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx` (`200` changed lines)
   - `frontend/src/features/knowledge/knowledge-document-detail-panel.tsx` (`177` changed lines)
   - `frontend/src/lib/api.ts` (`+61` lines adding strict `parseOptionalContextTokenLimit` + `declared_context_window_tokens` / `model_context_window_tokens` / `runtime_num_ctx_tokens` / `configured_num_ctx_tokens` / `effective_context_window_tokens` normalization)
   - `frontend/src/types/index.ts` (`+8` lines adding the exact matching TypeScript context telemetry fields on `EmbeddingCompatibilityDiagnosticsRecord` and optional fields on `KnowledgeDocumentChunkItem`)
   - Untracked frontend test suite: `frontend/src/__tests__/day69-70-context-diagnostics-and-parity.test.tsx`

*(All frontend edits belong to Shreyash's concurrent Day 69–70 workspace and were preserved untouched while cross-verifying exact DTO parity.)*

---

## 4. Files Inspected and Modified

### Backend & Integration Reference Files Inspected
- Prior reports: `docs/security/integration/Day67-68_Central_Integration_Verification_Report.md`, `Day67-68_DJ_Implementation_Report.md`, `Day67-68_Pranjal_Implementation_Report.md`, `Day67-68_Shreyash_Implementation_Report.md`
- Auth & rate-limit stack: `backend/app/core/config.py`, `backend/app/core/rate_limit.py`, `backend/app/auth/{__init__,contracts,rbac,security,service}.py`, `backend/app/api/v1/endpoints/auth.py`, `backend/app/audit/logger.py`
- Knowledge, Qdrant & endpoints: `backend/app/knowledge/{__init__,contracts,embeddings,ingestion,persistence,retrieval,storage}.py`, `backend/app/api/v1/endpoints/{knowledge,mitre,threat_intelligence,_phase3_common}.py`, `backend/app/api/v1/router.py`, `backend/app/services/qdrant_client.py`, `backend/app/core/{diagnostics,threat_sanitization}.py`
- Threat correlation & DB: `backend/app/threat_intelligence/{correlation,persistence}.py`, `backend/app/db/{base,session}.py`, `backend/app/db/migrations/011_create_incidents.sql`, `012_add_week7_search_and_fts_indexes.sql`, `backend/app/alerts/models.py`, `backend/app/incidents/models.py`
- Frontend parity check (read-only): `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, `frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx`

### Backend Files Modified or Created by DJ (Days 69–70)
1. **`backend/app/core/config.py`** — Added fail-closed `RATE_LIMIT_TRUST_PROXY_HEADERS: bool = False` and `RATE_LIMIT_TRUSTED_PROXY_CIDRS: str = ""` with strict bool and `ipaddress.ip_network` CIDR/control-char validators (normalizing IPv4-mapped `/128` entries cleanly).
2. **`backend/app/core/rate_limit.py`** — Added `_normalize_client_ip`, `_parse_trusted_proxy_networks`, `_is_trusted_proxy_peer`, `_extract_trusted_forwarded_client_ip`, and hardened `_extract_client_scope_ip` to canonicalize alternate IPv4/IPv6 forms (brackets, ports, zone suffixes, uncompressed IPv6, `::ffff:` mapped IPv4) and accept forwarded client headers (`X-Forwarded-For` right-to-left untrusted hop walk, `X-Real-IP`, `Forwarded`) **only** when `RATE_LIMIT_TRUST_PROXY_HEADERS=True`, `RATE_LIMIT_TRUSTED_PROXY_CIDRS` is non-empty, and `request.client.host` is inside a configured trusted CIDR; malformed hops fail closed to peer IP.
3. **`backend/app/auth/security.py`** — Hardened `LocalJwtTokenVerifier.verify_access_token` so when `user_store` is attached and active, post-minting changes to `acct.role` or `acct.tenant_id` reject stale JWTs fail-closed (`401`, `invalid_role` / `invalid_tenant`).
4. **`backend/app/knowledge/contracts.py`** — Added shared `reconcile_context_window_bounds()` helper and extended `EmbeddingCompatibilityDiagnosticsSummary` (with `protected_namespaces=()`) with `model_context_window_tokens` and `effective_context_window_tokens`, enforcing alias synchronization (`declared_context_window_tokens == model_context_window_tokens`) and non-inflated `effective_context_window_tokens` calculation (`min(declared, active_runtime)` ONLY when both bounds are known; `None` otherwise; explicit inflation rejected).
5. **`backend/app/knowledge/embeddings.py`** — Extended `EmbeddingCompatibilityReport` with `model_context_window_tokens` and `effective_context_window_tokens` using `reconcile_context_window_bounds()`; hardened `probe_ollama_model_runtime_limits` against malformed/ambiguous multi-line `num_ctx` parameters; fixed `LocalOllamaEmbeddingAdapter.check_health()` `_RuntimeCfg` dropping `KNOWLEDGE_OLLAMA_NUM_CTX`; added optional `pre_checked_runtime: Optional[OllamaRuntimeReport]` to `verify_embedding_lifecycle` to avoid duplicate `/api/tags` probes and preserve context telemetry across dimension mismatches when `/api/show` succeeded.
6. **`backend/app/knowledge/persistence.py`** — Added `ReadOnlyKnowledgeService._build_ollama_runtime_summary()` and optional `probe_embedding_status: bool = False` / `get_status_overview(..., probe_live: Optional[bool] = None)` while preserving default zero-network non-probing behavior (`probe_live=False` -> `ollama_runtime=None`, unprobed context bounds `None`); populated `model_context_window_tokens` and `effective_context_window_tokens` onto `EmbeddingCompatibilityDiagnosticsSummary`.
7. **`backend/app/api/v1/endpoints/knowledge.py`** — Added optional strict boolean query parameter `probe_live` (`default=False`) to `GET /api/v1/knowledge/status` allowlist (`_ALLOWED_STATUS_QUERY_KEYS`) with `inspect.signature` compatibility for test doubles.
8. **`backend/app/knowledge/storage.py`** — Hardened `QdrantKnowledgeStore._inspect_collection_info` so `ResponseHandlingException` wrapping network/HTTP transport errors (`httpx.HTTPError`, `OSError`, `ConnectionError`, alongside `_is_qdrant_timeout`) skips the redundant direct REST GET fallback instead of firing a second failing HTTP request.
9. **`backend/tests/test_day69_70_auth_context_and_reliability.py`** *(Created)* — Added Day 69–70 tests covering trusted-proxy rate limits, alternate IP canonicalization, JWT user-store role/tenant revalidation, full context-window reconciliation matrix, malformed `/api/show` metadata, `check_health` `KNOWLEDGE_OLLAMA_NUM_CTX` preservation, real `/api/v1/knowledge/status` + `?probe_live=true` serialization, batch vs single-chunk token telemetry, Qdrant `ConnectError` non-redundant fallback, and Migration 013 governance invariants.

---

## 5. Authentication Hardening Findings

1. **Configuration Fail-Closed Audit (`config.py`, `security.py`, `service.py`, `rbac.py`):**
   - `AUTH_PROVIDER_MODE` defaults to `"local_jwt_password"`, `AUTH_JWT_SECRET` defaults to `None` (`<32`-char values and control chars rejected by `Settings`), `AUTH_BOOTSTRAP_USERS_JSON` defaults to `None`.
   - When unconfigured (`Settings(_env_file=None)`), `get_token_verifier()` returns `None` (`401` on protected routes / `/me` / `/logout`) and `get_default_auth_service()` returns `UnconfiguredAuthService` (`503` on `/login` & `/refresh`). Zero fallback credentials exist.
2. **Bootstrap Credentials & Log Redaction:**
   - `ConfiguredUserAccountStore.from_json_str()` rejects any entry containing `"password"` plaintext key, enforces `scrypt$N$r$p$salt$hash` (`N=16384, r=8, p=1, dklen=32`, minimum `N >= 1024`, `16`-byte salt), rejects duplicate `user_id`/`username`/`email`, and enforces strict bool `is_active`.
   - `app/audit/logger.py` scrubs `_SENSITIVE_DETAIL_KEYS` (`password`, `refresh_token`, `access_token`, `jwt_secret`, suffixes `_password`/`_secret`/`_token`) to `"[REDACTED]"`.
3. **Anti-Enumeration & Token Validation:**
   - `LocalJwtAuthService.authenticate` burns constant `scrypt` work (`verify_dummy_password`) on missing accounts and returns identical `401 "Invalid credentials"` across unknown usernames, bad passwords, and disabled accounts (`is_active=False`).
   - `decode_and_verify_jwt` enforces `{"alg":"HS256","typ":"JWT"}`, `iss`, `aud`, `token_use` (`"access"` vs `"refresh"` separation), `30s` clock skew (`nbf`/`iat`/`exp`), required non-blank `jti`, strict `AuthRoleEnum`, and optional `_SAFE_TENANT_RE` `tenant_id`.
   - `LocalJwtTokenVerifier.verify_access_token` checks `HybridTokenRevocationStore` (`auth:revoked:jti:<jti>`, Redis + `10_000`-entry local TTL store) and now additionally verifies live `user_store` `role` and `tenant_id` parity on every token check when configured.

---

## 6. Trusted-Proxy / Rate-Limit Findings

- **Pre-Hardening Finding (`backend/app/core/rate_limit.py`):**
  - `_extract_client_scope_ip` previously read raw `request.client.host.strip()[:64]` without any trusted-proxy configuration (`RATE_LIMIT_TRUST_PROXY_HEADERS` / `RATE_LIMIT_TRUSTED_PROXY_CIDRS` did not exist) and without IP canonicalization (`ipaddress`).
  - As a result: (a) alternate socket representations of the same client (e.g., `192.0.2.10`, `192.0.2.10:51234`, `::ffff:192.0.2.10`, `0:0:0:0:0:0:0:1` vs `::1`, `2001:0db8::1` vs `2001:db8::1`, `fe80::1%eth0`) mapped to distinct Redis buckets, and (b) deployments behind a reverse proxy had no safe opt-in policy for `X-Forwarded-For`.
- **Day 69–70 Hardening Implemented:**
  - `RATE_LIMIT_TRUST_PROXY_HEADERS` defaults to `False` and `RATE_LIMIT_TRUSTED_PROXY_CIDRS` defaults to `""`.
  - `_normalize_client_ip` parses all candidate IPs with `ipaddress.ip_address` (stripping optional ports/brackets/zones and unwrapping IPv4-mapped `::ffff:x.x.x.x`), collapsing alternate representations into one canonical IP string.
  - Spoofed `X-Forwarded-For`, `X-Real-IP`, and `Forwarded` headers are ignored unless `RATE_LIMIT_TRUST_PROXY_HEADERS=True`, at least one valid trusted CIDR is configured, AND canonicalized `request.client.host` is inside a configured trusted CIDR.
  - When behind a trusted proxy, `X-Forwarded-For` / `Forwarded` are parsed **right-to-left** (`<= 16` hops, `<= 2048` chars), skipping trusted internal proxy CIDRs and selecting the rightmost valid untrusted client hop; malformed hops fail closed to canonical peer IP so arbitrary non-IP bucket strings can never be injected.
  - HTTP `429 Too Many Requests` + numeric `Retry-After` header and scrubbed `rate_limit.exceeded` audit events remain consistent (`LoginAttemptTracker` continues symmetric SHA-256 `auth:fail:<24-hex>` throttling).

---

## 7. Tenant Identity Audit

Verified end-to-end across:
`ConfiguredUserAccountStore -> AuthUserDTO -> HS256 JWT -> LocalJwtTokenVerifier -> AuthenticatedPrincipal -> RBAC -> Knowledge API -> ReadOnlyKnowledgeService / RAGRetrievalService / Repository`

1. **`ConfiguredUserAccountStore` & `AuthUserDTO`:** `tenant_id` validated strictly via `_validate_optional_tenant` (`^[a-z0-9][a-z0-9._:-]{0,63}$`, no `..`, `@`, whitespace, or control chars).
2. **`create_signed_jwt` / `decode_and_verify_jwt`:** Embeds validated `tenant_id` in signed claims (`HS256`) and rejects malformed/tampered `tenant_id` claims with `401` (`invalid_tenant`).
3. **`LocalJwtTokenVerifier` & `AuthenticatedPrincipal`:** Resolves `tenant_id` strictly from verified JWT claims (preserving `tenant_id` immutability on direct `AuthenticatedPrincipal` instances and failing closed with `401 invalid_tenant` if `user_store` `tenant_id` changed since minting).
4. **RBAC & Rate-Limit Scope (`rate_limit.py`):** `build_rate_limit_scope` isolates Redis keys as `api:tenant:{tenant_id}:{user_id}:{path}` and returns `403` on invalid non-null `tenant_id` context. Client headers (`X-Role`, `X-User`, `X-Tenant-ID`) are ignored.
5. **Knowledge & Correlation Services:**
   - `/api/v1/knowledge/documents`, `/documents/{document_id}`, and `/retrieve` reject caller `?tenant_id=` or body `filters.tenant_id` conflicts against `principal.tenant_id` with HTTP `422`, and return `404` for cross-tenant document UUID lookups.
   - `ReadOnlyKnowledgeService.list_documents` validates `norm_tenant` across both Qdrant composed scroll results and SQL repository rows (raising `PersistenceValidationError` on missing `q_tenant` when scoped, or any PostgreSQL/Qdrant tenant disagreement).
   - **Documented Contract Note (`tenant_id=None`):** Existing Phase 3 tests (`test_day61_62_central_integration.py`) preserve `principal.tenant_id = None` for non-tenant-pinned global principals (`hdr_none`) while enforcing strict scoping whenever `principal.tenant_id` or `?tenant_id=` / `filters.tenant_id` is supplied; Migration 013 user table readiness recommends `NOT NULL DEFAULT 'default'` (or explicit nullable system scope governed by RBAC) once DB-backed users replace `AUTH_BOOTSTRAP_USERS_JSON`.

---

## 8. Migration 013 Readiness Assessment (Design Only — Zero DDL Executed)

- **Governance Status:** Migrations `001`–`012` remain completely immutable (`12` `.sql` files in `backend/app/db/migrations/`, `12` SQLAlchemy tables in `Base.metadata.tables`). Zero Migration `013` or `014+` DDL was created or executed, and operator authentication remains exclusively config-driven (`AUTH_BOOTSTRAP_USERS_JSON`).
- **Identified Spec Gap Confirmed:** `MIGRATION_013_SPEC["users"]` (`backend/app/auth/contracts.py:179-194`, verified untouched for Day 67–68 test compatibility `test_day67_68_auth_sanitization_and_calibration.py:120`) omits `tenant_id`, while runtime `AuthUserDTO`, JWT claims, and `AuthenticatedPrincipal` already require/carry `tenant_id`.

### 8.1 Proposed `users` and `auth_audit_logs` Schema Specification (For Future PO-Approved Migration 013)

1. **`users` table:**
   - **Keys:** `id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY` (or `SERIAL PRIMARY KEY` matching `001`–`011`), `user_id VARCHAR(64) NOT NULL UNIQUE` (external immutable ID referenced in JWT `sub`).
   - **Tenant Identity:** `tenant_id VARCHAR(64) NOT NULL` *(or `VARCHAR(64) NULL` if global cross-tenant `admin` / `service` accounts require explicit `NULL`; recommended default `'default'` or explicit `CHECK (tenant_id ~ '^[a-z0-9][a-z0-9._:-]{0,63}$')`, matching `_SAFE_TENANT_RE`)*.
   - **Identity & Uniqueness Decision:**
     - `username VARCHAR(128) NOT NULL`
     - `email VARCHAR(255) NULL` *(partial unique index on `LOWER(email)` WHERE `email IS NOT NULL`)*
     - **Tenant-Scoped Uniqueness vs Global Login Ambiguity:** Because `POST /api/v1/auth/login` currently accepts `{ username | email, password }` without requiring a caller-supplied `tenant_id` (preventing tenant enumeration on login), case-insensitive **global uniqueness** on `LOWER(username)` and `LOWER(email)` (while associating every account row cleanly with `tenant_id`) prevents login lookup collisions while keeping multi-tenant isolation unambiguous. *(Alternative: composite `(tenant_id, LOWER(username))` uniqueness only if login DTO is extended with `tenant_id` via coordinated API change — currently NOT needed.)*
   - **Credential, Rotation & Disablement Columns:**
     - `password_hash TEXT NULL` *(scrypt/argon2id PHC string; `CHECK (auth_provider <> 'local_jwt_password' OR password_hash IS NOT NULL)` — zero plaintext password column)*
     - `auth_provider VARCHAR(32) NOT NULL DEFAULT 'local_jwt_password'`
     - `external_subject VARCHAR(255) NULL`
     - `role VARCHAR(32) NOT NULL` (`CHECK (role IN ('admin','senior_analyst','analyst','read_only','service','agent'))`)
     - `is_active BOOLEAN NOT NULL DEFAULT TRUE`, `disabled_at TIMESTAMPTZ NULL`, `disabled_reason VARCHAR(256) NULL`
     - `failed_login_attempts INTEGER NOT NULL DEFAULT 0`, `locked_until TIMESTAMPTZ NULL`
     - `password_updated_at TIMESTAMPTZ NULL`, `password_version INTEGER NOT NULL DEFAULT 1`, `token_min_iat BIGINT NULL` *(enables immediate invalidation of pre-rotation/pre-disablement JWTs without per-token DB lookup overhead)*
     - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
   - **Indexes:** `uq_users_user_id (user_id)`, `uq_users_username_lower (LOWER(username))`, `uq_users_email_lower (LOWER(email)) WHERE email IS NOT NULL`, `idx_users_tenant_role_active (tenant_id, role, is_active)`, `idx_users_locked_until (locked_until) WHERE locked_until IS NOT NULL`.

2. **`auth_audit_logs` table (or unified `audit_logs` extending `MIGRATION_013_SPEC["audit_logs"]`):**
   - **Columns:** `id BIGSERIAL PRIMARY KEY`, `audit_id VARCHAR(36) NOT NULL UNIQUE`, `occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, `event_type VARCHAR(64) NOT NULL` (e.g. `auth.login_succeeded`, `auth.login_denied`, `auth.refresh_succeeded`, `auth.logout`, `authz.deny`, `rate_limit.exceeded`), `actor_user_id VARCHAR(64) NULL REFERENCES users(user_id) ON DELETE RESTRICT`, `actor_username VARCHAR(128) NULL`, `actor_role VARCHAR(32) NULL`, `tenant_id VARCHAR(64) NULL`, `resource_type VARCHAR(64) NOT NULL`, `resource_id VARCHAR(128) NULL`, `action VARCHAR(32) NOT NULL`, `outcome VARCHAR(32) NOT NULL`, `token_jti VARCHAR(128) NULL`, `refresh_token_jti VARCHAR(128) NULL`, `client_ip VARCHAR(64) NULL`, `correlation_id VARCHAR(128) NULL`, `details JSONB NOT NULL DEFAULT '{}'::jsonb` *(redacted only; zero passwords/JWTs)*.
   - **Indexes:** `idx_auth_audit_occurred_at (occurred_at DESC)`, `idx_auth_audit_tenant_event (tenant_id, event_type, occurred_at DESC)`, `idx_auth_audit_actor_user (actor_user_id, occurred_at DESC)`, `idx_auth_audit_token_jti (token_jti) WHERE token_jti IS NOT NULL`, `idx_auth_audit_corr (correlation_id) WHERE correlation_id IS NOT NULL`.
   - **Retention / Integrity:** Append-only (`ON DELETE RESTRICT` FK on `actor_user_id` matching Phase 2 migrations `009`–`011`; no cascading hard deletes of users so forensic attribution stays intact — accounts disable via `is_active=FALSE` + `disabled_at`).

### 8.2 PostgreSQL `UserRepository` vs `ConfiguredUserAccountStore` Coexistence Design

1. **Shared Protocol Abstraction:** Define `UserAccountStoreProtocol` implemented by both `ConfiguredUserAccountStore` (bootstrap/hermetic tests, zero Postgres dependency) and future `PostgresUserRepository(session)`.
2. **Contract & Security Stability:** Keep `AuthLoginRequest` / `AuthLoginResponse` (`expires_in`, `refresh_expires_in`, `AuthUserDTO` including `tenant_id`), `scrypt` PHC verification + `verify_dummy_password` anti-enumeration (`401 "Invalid credentials"`), and Redis `HybridTokenRevocationStore` (`jti`) unchanged.
3. **Bootstrap / Hermetic Test Isolation:** Retain `ConfiguredUserAccountStore` explicitly when `AUTH_USER_STORE_MODE="bootstrap"` or in unit/integration tests; optionally support one-time idempotent CLI/migration seeder reading `AUTH_BOOTSTRAP_USERS_JSON` (already `scrypt`-hashed — never plaintext) into `users`.
4. **Disablement & Password Rotation:** Disabling a user (`is_active=False`, `disabled_at=NOW()`) immediately rejects login, `/refresh`, and `LocalJwtTokenVerifier.verify_access_token`; rotating password updates `password_hash`, `password_updated_at`, and `token_min_iat = NOW()` so older access/refresh tokens fail closed (`401`) even before Redis TTL expiry.
5. **Database Unavailability Fail-Closed Behavior:** When PostgreSQL is unreachable or times out (`PostgresUserRepository`), `/login`, `/refresh`, and verifier checks MUST fail closed cleanly (`503` on `/login`/`/refresh`, `401` on bearer routes, bounded timeout, zero silent fallback to bootstrap defaults when Postgres store mode is active).
6. **Rollback Considerations:** Forward additive DDL (`CREATE TABLE IF NOT EXISTS ...`) matches `001`–`012`; clean rollback disables DB store feature flag (`AUTH_USER_STORE_MODE="bootstrap"`) without dropping audit history first, or executes approved paired down-migration dropping `auth_audit_logs` before `users` ONLY on empty/pre-cutover environments.

---

## 9. Runtime Context Telemetry Implementation

Implemented across `contracts.py`, `embeddings.py`, `persistence.py`, and `endpoints/knowledge.py`:

1. **Canonical Field Exposure on `/api/v1/knowledge/status` (`EmbeddingCompatibilityDiagnosticsSummary` & `EmbeddingCompatibilityReport`):**
   - `declared_context_window_tokens` and `model_context_window_tokens` *(synchronized aliases via `reconcile_context_window_bounds()`; conflicts rejected with `ValueError`)*.
   - `runtime_num_ctx_tokens` *(parsed from Ollama `/api/show` `parameters` `num_ctx` ONLY; invalid/ambiguous multi-line `num_ctx` returns `None`)*.
   - `configured_num_ctx_tokens` *(from validated `Settings.KNOWLEDGE_OLLAMA_NUM_CTX` override)*.
   - `effective_context_window_tokens` *(strictly `min(model_context_window_tokens, active_runtime_ctx)` where `active_runtime_ctx = configured_num_ctx_tokens ?? runtime_num_ctx_tokens`, computed ONLY when BOTH declared and active runtime limits are verified positive integers; strictly `None` when either bound is unknown so declared capacity is never overstated as verified runtime capacity)*.
   - `observed_dimension` / `actual_dimension` *(synchronized non-boolean bounded ints)*.
2. **Default Non-Probing vs Explicit Opt-In Live Probe:**
   - `GET /api/v1/knowledge/status` (default, `probe_live=False`) preserves L-49 zero-network-call guarantee (`ollama_runtime: null`, `verified_via_live_probe: false`, `effective_context_window_tokens: null`).
   - `GET /api/v1/knowledge/status?probe_live=true` (strict boolean validated via `parse_strict_query_bool`) executes one read-only `probe_ollama_runtime()` + `verify_embedding_lifecycle(..., pre_checked_runtime=runtime_report, probe_inference=True)` pass (zero duplicate `/api/tags` retries) and serializes `ollama_runtime` + verified `model_context_window_tokens`, `runtime_num_ctx_tokens`, `effective_context_window_tokens`, and `observed_dimension`.
3. **Fixes Discovered & Resolved:**
   - Fixed `LocalOllamaEmbeddingAdapter.check_health()` dropping `KNOWLEDGE_OLLAMA_NUM_CTX` inside `_RuntimeCfg`.
   - Fixed Pydantic `UserWarning` (`model_context_window_tokens` vs `model_` namespace) by setting `protected_namespaces=()` on `EmbeddingCompatibilityDiagnosticsSummary`.
   - Verified D65-02 batch vs single-chunk telemetry separation: single-chunk `/api/embed` records `token_telemetry_scope="per_chunk"` + exact `measured_single_chunk_tokens`; multi-chunk batches record `token_telemetry_scope="aggregate_batch"` + `aggregate_batch_tokens` while keeping chunk `measured_token_count=None` (never estimated from characters).

---

## 10. Live Ollama Host Verification Results

- **Status Classification:** **`INSTALLED_AND_AVAILABLE`**
- **Binary & Version:** `C:\Users\ACER\AppData\Local\Programs\Ollama\ollama.exe` (`version 0.40.21`), launched cleanly in headless server mode (`ollama.exe serve` on `127.0.0.1:11434`; initially stopped on host boot before launch).
- **Live `/api/tags` (`GET http://127.0.0.1:11434/api/tags` -> `HTTP 200`):**
  - Installed models: `all-minilm:latest` (`digest: 1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef`, `45,960,996` bytes, `23M`, `F16`, `capabilities: ["embedding"]`).
  - `nomic-embed-text` is **not** installed on this host (not pulled, respecting model governance).
- **Live `/api/show` Metadata (`all-minilm:latest`):**
  - `bert.embedding_length = 384` (matches default `KNOWLEDGE_EMBEDDING_DIMENSION=384` — unchanged)
  - `bert.context_length = 512` (`model_context_window_tokens = 512`, `declared_context_window_tokens = 512`)
  - Modelfile `parameters`: `num_ctx 256` (`runtime_num_ctx_tokens = 256`)
  - **Effective Context Bound:** `effective_context_window_tokens = 256` (`min(512, 256)`)
- **Live End-to-End `/api/v1/knowledge/status?probe_live=true` Result:** Passed inside `test_day69_status_endpoint_context_serialization_and_batch_tokens` and `test_day67_68_d65_01_effective_context_and_d65_02_batch_token_telemetry` (live `all-minilm:latest` probe + `KNOWLEDGE_OLLAMA_NUM_CTX=512` saturation check).
- **Default App Config Unchanged:** `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `KNOWLEDGE_OLLAMA_NUM_CTX=None`.

---

## 11. Qdrant Timeout and Concurrency Verification

- **Audited Modules:** `backend/app/services/qdrant_client.py` and `backend/app/knowledge/storage.py`.
- **Verified Behaviors:**
  1. **Timeout Separation:** `QdrantService.connect()` uses `INFRA_CONNECT_TIMEOUT_SECONDS` for startup `get_collections()` readiness while keeping `QdrantClient(..., timeout=operation_timeout)` (`max(INFRA_CONNECT_TIMEOUT_SECONDS, QDRANT_OPERATION_TIMEOUT_SECONDS, KNOWLEDGE_QDRANT_TIMEOUT_SECONDS)`), and `check_health()` uses `INFRA_HEALTH_TIMEOUT_SECONDS`.
  2. **`ReadTimeout` Classification & Cancellation Propagation:** Both `ResponseHandlingException(httpx.ReadTimeout(...))` and direct `httpx.ReadTimeout` classify cleanly into `DEPENDENCY_TIMEOUT` / `qdrant_timeout` / `KnowledgeStorageTimeoutError` without retry; `asyncio.CancelledError` (`BaseException`) propagates cleanly across `connect`, `check_health`, `get_collection_status`, and `search_chunks`.
  3. **No Redundant Fallback Path Fixed:** Hardened `QdrantKnowledgeStore._inspect_collection_info()` so `ResponseHandlingException` wrapping `httpx.HTTPError` / `OSError` / `ConnectionError` (e.g., `ConnectError`, alongside `ReadTimeout`) skips direct REST fallback (`0` extra requests), reserving single HTTP JSON fallback strictly for older `qdrant-client` Pydantic schema validation mismatches.
  4. **Concurrent & Cleanly Isolated Operation:** Verified `test_day63_64_qdrant_timeouts_and_week10_readiness.py` and `test_day65_66_qdrant_concurrency_observed_dim_and_chunk_context.py` (`7 passed, 2 skipped` in `34.49s` — controlled concurrency, mixed timeout isolation, secret URL scrubbing, cancellation, zero REST retries all passed; the 2 skipped tests require live Qdrant `127.0.0.1:6333`, which was offline on this host).

---

## 12. Coordination Contracts Published for Shreyash and Pranjal

### 12.1 For Shreyash — Verified Backend `/api/v1/knowledge/status` Contracts (Captured Directly from Runtime Models)

1. **Default Non-Probing Response (`GET /api/v1/knowledge/status`):**
   ```json
   {
     "state": "unavailable",
     "diagnostic_code": "qdrant_unavailable",
     "rag_enabled": true,
     "collection_names": [],
     "collection_count": 0,
     "collections": [],
     "message": "Qdrant client failed to connect or service is unreachable",
     "checked_at": "2026-12-09T17:31:32.542249Z",
     "embedding_provider": "local_ollama",
     "embedding_model": "all-minilm",
     "embedding_status": "configured_unprobed",
     "embedding_diagnostic_code": "embedding_configured_unprobed",
     "embedding_dimension": 384,
     "verified_via_live_probe": false,
     "ollama_runtime": null,
     "embedding_compatibility": {
       "status": "configured_unprobed",
       "provider": "local_ollama",
       "model": "all-minilm",
       "expected_dimension": 384,
       "actual_dimension": null,
       "observed_dimension": null,
       "compatible": null,
       "diagnostic_code": "embedding_configured_unprobed",
       "message": "Documented reference for 'all-minilm': 384d; live probe not run (dimension never assumed from name alone)",
       "checked_at": "2026-12-09T17:31:32.542249Z",
       "verified_via_live_probe": false,
       "declared_context_window_tokens": null,
       "model_context_window_tokens": null,
       "runtime_num_ctx_tokens": null,
       "configured_num_ctx_tokens": null,
       "effective_context_window_tokens": null
     }
   }
   ```

2. **Explicit Live-Probed Response (`GET /api/v1/knowledge/status?probe_live=true` against host Ollama `all-minilm:latest`):**
   ```json
   {
     "state": "unavailable",
     "diagnostic_code": "qdrant_unavailable",
     "rag_enabled": true,
     "collection_names": [],
     "collection_count": 0,
     "collections": [],
     "message": "Qdrant client failed to connect or service is unreachable",
     "checked_at": "2026-12-09T17:31:32.542249Z",
     "embedding_provider": "local_ollama",
     "embedding_model": "all-minilm",
     "embedding_status": "compatible",
     "embedding_diagnostic_code": "ok",
     "embedding_dimension": 384,
     "verified_via_live_probe": true,
     "ollama_runtime": {
       "status": "reachable",
       "reachable": true,
       "configured_model": "all-minilm",
       "available_models": ["all-minilm:latest"],
       "model_present": true,
       "checked_at": "2026-12-09T17:31:32.542249Z",
       "error_code": null,
       "message": "Ollama reachable with 1 local model(s) listed",
       "verified_via_live_probe": true
     },
     "embedding_compatibility": {
       "status": "compatible",
       "provider": "local_ollama",
       "model": "all-minilm",
       "expected_dimension": 384,
       "actual_dimension": 384,
       "observed_dimension": 384,
       "compatible": true,
       "diagnostic_code": "ok",
       "message": "Verified embedding dimension 384 matches configured dimension 384",
       "checked_at": "2026-12-09T17:31:32.542249Z",
       "verified_via_live_probe": true,
       "declared_context_window_tokens": 512,
       "model_context_window_tokens": 512,
       "runtime_num_ctx_tokens": 256,
       "configured_num_ctx_tokens": null,
       "effective_context_window_tokens": 256
     }
   }
   ```

3. **Missing/Unknown, Partial & Error Semantics (Verified Parity with `frontend/src/lib/api.ts`):**
   - Unknown/unavailable telemetry fields always serialize explicit JSON `null` (never estimated from strings/model names).
   - Partial diagnostics (`declared` known + `runtime` null, or `runtime` known + `declared` null) preserve known side while returning `effective_context_window_tokens: null`.
   - `observed_dimension` and `actual_dimension` remain synchronized on `EmbeddingCompatibilityDiagnosticsSummary`.
   - Standard backend error envelopes: `401`/`403` (`detail`), `422` (`{"message": "Validation error", "errors": [...], "error_code"?: "..."}`), `429` (`detail` + numeric `Retry-After`), `500` (`detail` + `error_code` e.g. `"embedding_dimension_mismatch"` / `"malformed_stored_data"`), `503` (`detail` + `error_code` e.g. `"service_unavailable"` / `"qdrant_unavailable"` / `"postgres_unavailable"` / `"feature_disabled"`), `504` (`detail` + `"dependency_timeout"`). Invalid `probe_live` (e.g. `?probe_live=maybe`) returns `422`.

### 12.2 For Pranjal — Verified Security, Tenant, Rate-Limit & Retrieval Governance Contracts

- **Tenant Identity Enforcement:** JWT `tenant_id` binds `AuthenticatedPrincipal.tenant_id`; `LocalJwtTokenVerifier` rejects post-issuance role/tenant changes when `user_store` is attached; caller `?tenant_id=` or filter `tenant_id` mismatch returns `422`; cross-tenant document UUID lookup returns `404`; `X-Tenant-ID`/`X-Role` headers are ignored.
- **Authenticated Retrieval:** `POST /api/v1/knowledge/retrieve` enforces `ANALYST_OR_HIGHER_ROLES` + Redis per-tenant/user rate limit (`429` + `Retry-After`, `READ_ONLY -> 403`, unauth `-> 401`, `KNOWLEDGE_RAG_ENABLED=False -> 503`).
- **Rate Limiting & Trusted-Proxy Boundary:** `enforce_ip_rate_limit` canonicalizes IPv4/IPv6 representations (`::ffff:x.x.x.x -> x.x.x.x`) and ignores `X-Forwarded-For`/`X-Real-IP`/`Forwarded` unless `RATE_LIMIT_TRUST_PROXY_HEADERS=True` AND peer IP matches `RATE_LIMIT_TRUSTED_PROXY_CIDRS`; `LoginAttemptTracker` throttles uniformly by identifier SHA-256 prefix without username oracle.
- **Audit Events:** Auth/rate-limit/RBAC denials emit structured events via `app/audit/logger.py` with `"password"`, `"refresh_token"`, `"access_token"`, secrets scrubbed to `"[REDACTED]"`.
- **Prompt-Injection & Retrieval Threshold Governance:** `D65-04` `_normalize_for_prompt_injection_scan` and `is_untrusted_data=True` containment remain intact (`backend/app/core/threat_sanitization.py`); `RAGQueryRequest.min_score` production default remains strictly `None`.

---

## 13. Regression Test Commands, Counts, Warnings, Failures, and Durations

*(All runs executed against `c:\Users\ACER\Downloads\AutoSOC\backend\.venv\Scripts\python.exe` after the final code edit.)*

| Check | Exact Command | Exit Code | Counts & Duration | Warnings | Scope / Classification |
|---|---|---|---|---|---|
| **Python Compile** | `.\backend\.venv\Scripts\python.exe -m compileall -q backend\app backend\tests` | `0` | Clean AST compile (`117` test files total) | `0` | `STATIC` |
| **Day 69–70 Focused Suite** | `.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_day69_70_auth_context_and_reliability.py -v` | `0` | **`5 passed, 0 failed, 0 skipped` (`13.43s`)** | **`0`** | `LIVE_OLLAMA` + `MOCKED` + `UNIT` |
| **Day 67–68 DJ Auth & Telemetry** | `.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_day67_68_auth_and_diagnostics.py -v` | `0` | **`3 passed, 0 failed, 0 skipped` (`21.04s`)** | **`0`** | `LIVE_OLLAMA` + `MOCKED` + `UNIT` |
| **Day 46–49 Auth / Security Closure** | `.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_day46_47_auth_orchestration_events.py backend\tests\test_day47_incident_auth_search_conservation_security.py backend\tests\test_day48_49_phase2_security_closure.py -q` | `0` | **`10 passed, 0 failed, 8 skipped` (`46.55s`)** | **`0`** | `MOCKED` + `UNIT` *(8 skipped due to stopped local PostgreSQL/Redis)* |
| **Day 63–66 Qdrant Timeouts & Concurrency** | `.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_day63_64_qdrant_timeouts_and_week10_readiness.py backend\tests\test_day65_66_qdrant_concurrency_observed_dim_and_chunk_context.py -q` | `0` | **`7 passed, 0 failed, 2 skipped` (`34.49s`)** | **`0`** | `LIVE_OLLAMA` + `MOCKED` *(2 skipped due to stopped local Qdrant)* |
| **Day 61–62 Central Integration** | `.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_day61_62_central_integration.py -q` | `0` | **`4 passed, 0 failed, 1 skipped` (`15.74s`)** | **`0`** | `LIVE_OLLAMA` + `MOCKED` *(1 skipped due to stopped local Qdrant/Redis)* |
| **Complete Phase 3 Days 50–70 Regression (`27` files)** | `$p3 = (Get-ChildItem "backend\tests" -Filter "test_day5*.py") + (Get-ChildItem "backend\tests" -Filter "test_day6*.py") \| Sort-Object Name \| % FullName; .\backend\.venv\Scripts\python.exe -m pytest @p3 -q` | `1` *(Qdrant offline)* | **`187 passed, 6 failed, 21 skipped` (`230.40s`)** | **`0`** | `LIVE_OLLAMA` + `MOCKED` + `FIXTURE` *(all `6` failures strictly `127.0.0.1:6333` Qdrant offline)* |
| **Phase 2 Days 40–49 Regression (`15` files)** | `$p2 = Get-ChildItem "backend\tests" -Filter "test_day4*.py" \| Sort-Object Name \| % FullName; .\backend\.venv\Scripts\python.exe -m pytest @p2 -q` | `1` *(Postgres offline)* | **`168 passed, 1 failed, 28 skipped` (`262.75s`)** | **`0`** | `MOCKED` + `UNIT` *(only failure: `test_day40_live_postgres_and_kafka_runtime_activation_e2e` `ConnectionRefusedError` on stopped `:5432`)* |
| **Infra Health (`verify.py`)** | `.\backend\.venv\Scripts\python.exe .\backend\verify.py` | `1` | `Postgres: False`, `Redis: False`, `Qdrant: False`, `Kafka: False` | — | `LIVE_CHECK` *(Docker Desktop engine stopped)* |

- **Exact `6` Phase 3 Offline-Qdrant Failures Identified:**
  1. `test_day57_58_embedding_rag_security.py::test_day57_retrieval_filters_and_live_qdrant_isolation` (`assert live_qdrant.client is not None`)
  2. `test_day59_60_multidomain_correlation_security.py::test_day59_all_six_domains_validation_chunking_sql_dtos_and_live_qdrant` (`assert live_qdrant.client is not None`)
  3. `test_day59_60_multidomain_correlation_security.py::test_day59_multi_tenant_isolation_and_conflicting_ioc_non_elevation` (`unavailable == success`, Qdrant `:6333` stopped)
  4. `test_day59_60_multidomain_correlation_security.py::test_day59_attack_catalog_bounds_and_req_output_004` (`unavailable == empty`, Qdrant `:6333` stopped)
  5. `test_day59_60_multidomain_correlation_security.py::test_day60_detection_and_alert_correlation_rag_scenarios_matrix` (`assert live_qdrant.client is not None`)
  6. `test_day65_66_central_integration.py::test_day65_66_central_live_ollama_qdrant_and_http_retrieve_round_trip` (live Ollama passed; `assert await q_svc.check_health() is True` failed on stopped Qdrant `:6333`)
- **Days 1–39 Phase 1/2 Suite Scope Note:** Not run in full because Docker Desktop (`postgres`, `redis`, `qdrant`, `kafka`) is offline on this host; all Day 40–49 Phase 2 tests and all Day 50–70 Phase 3 tests were executed in full.

---

## 14. Explicit Statement of Mocked Versus Live Checks

- **`LIVE_OLLAMA` (Real Inference & Runtime Metadata Verified):**
  - Host daemon `ollama.exe` `0.40.21` running on `127.0.0.1:11434` (`GET /api/tags`, `POST /api/show`, `POST /api/embed` on `all-minilm:latest` `384d` / `bert.context_length=512` / `num_ctx=256`, plus explicit `KNOWLEDGE_OLLAMA_NUM_CTX=512` saturation test and `GET /api/v1/knowledge/status?probe_live=true` live FastAPI TestClient serialization inside `test_day69_70_auth_context_and_reliability.py` and `test_day67_68_auth_and_diagnostics.py`).
- **`MOCKED` / `UNIT` / `FIXTURE` Checks:**
  - Trusted/untrusted proxy rate-limit scenarios (`_MemRateLimitRedis`), JWT/user-store verification (`ConfiguredUserAccountStore`, `HybridTokenRevocationStore`), mocked `/api/show` malformed metadata (`httpx.MockTransport`), partial/missing context bounds, batch token telemetry, and Qdrant timeout/ConnectError non-fallback (`_ConnectFailClient` + `httpx.MockTransport`).
  - `DeterministicFixtureEmbeddingAdapter` verified strictly separate (`token_telemetry_scope="unavailable"`, zero fabricated token counts).
- **`BLOCKED_DOCKER_STOPPED` (Live Backing Containers Unavailable on Current Host):**
  - PostgreSQL (`5432`), Redis (`6379`), Qdrant (`6333`), Kafka (`9092`) failed health/socket checks via `verify.py` (`dockerDesktopLinuxEngine` named pipe absent), causing the `7` live-container assertions and environment-guarded skips noted in Section 13.

---

## 15. Remaining Limitations and Blockers

1. **Local Docker Infrastructure Stopped (`BLOCKER` for Live PG/Redis/Qdrant/Kafka End-to-End):** `dockerDesktopLinuxEngine` is not active on this host, leaving PostgreSQL, Redis, Qdrant, and Kafka unreachable for live container tests (central integration will require starting Docker services before full live cross-store validation).
2. **Migration 013 / Decision #6 Remains Approval-Gated:** Operator accounts stay configured in `AUTH_BOOTSTRAP_USERS_JSON` rather than PostgreSQL `users` / `auth_audit_logs` tables; API user lifecycle administration and `token_min_iat` rotation enforcement await Project Owner approval of Migration 013 (updated to include `tenant_id`).
3. **Redis Revocation Process-Local Fallback (`HybridTokenRevocationStore`):** Single-process bounded TTL fallback works cleanly during unit tests or Redis outages, but multi-worker JWT revocation consistency still depends on live Redis.
4. **Central vs ACER Host Model Inventory:** `all-minilm:latest` (`384d`) is installed and live-verified; `nomic-embed-text:latest` (`768d`) is absent here.
5. **Runtime Route & Flag Posture Maintained:** `44` OpenAPI paths mounted (`30` Phase 1/2 + `10` read-only Phase 3 + `4` `/api/v1/auth/*`); unapproved correlation/status-mutation/Phase 4+ routes remain unmounted (`404`); `TI_ENABLED`, `TI_FEED_INGESTION_ENABLED`, `TI_PERSISTENCE_ENABLED`, `KNOWLEDGE_RAG_ENABLED`, `LLM_ENABLED`, `SIGMA_DETECTION_ENABLED`, and `RATE_LIMIT_TRUST_PROXY_HEADERS` remain `False`.

---

## 16. Advisory Recommendations for Days 71–72 (Week 11 — Advisory Only, Not Implemented)

Based strictly on the immutable 36-week Phase 3 roadmap (`Weeks 8–11`, Days `50–77`; Week 11 starts Day `71`), current Day 69–70 state, and remaining blockers:

1. **Docker Backing Services & Central Integration Matrix (`Day 71`):** Bring up `postgres`, `redis`, `qdrant`, and `kafka` (`docker compose up -d`) in a clean test environment to re-verify the `6` live-Qdrant Phase 3 tests, `1` live-Postgres/Kafka Day 40 E2E test, and multi-worker live Redis `X-Forwarded-For` trusted-proxy rate limiting + revocation before Week 10 closeout.
2. **Project Owner Review of Migration 013 (`users` + `tenant_id` + `auth_audit_logs`) & `014+` Scope (`Day 71–72`):** Present the Section 8 Migration 013 schema specification (`tenant_id` addition, `token_min_iat`, `auth_audit_logs`) for explicit Project Owner Decision #6 sign-off, while keeping `ConfiguredUserAccountStore` intact for hermetic tests.
3. **Week 11 Knowledge & TI Layer Hardening (`Days 71–72`, Phase 3 Only):** Once backing services are online and if authorized, evaluate persistent PostgreSQL/Qdrant reconciliation tests against live Docker Postgres/Qdrant, coordinate with Shreyash/Pranjal on live UI consumption of `?probe_live=true` opt-in diagnostics vs default `/status`, and prepare Week 11 Phase 3 pre-Phase 4 readiness gate checks without accelerating any Phase 4+ LLM/LangGraph/SHAP/SOAR features.
