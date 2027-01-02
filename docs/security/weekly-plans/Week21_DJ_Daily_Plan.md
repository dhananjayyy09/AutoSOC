# AutoSOC — Week 21 Daily Implementation Plan (DJ)

- **Developer / Ownership:** DJ — Backend Architecture, Orchestration, AI Infrastructure and DevOps
- **Phase / Week:** Phase 5 — Multi-Agent System · Week 21 · Days 134–140 *(strictly 4+3 cadence)*
- **Verified Baseline:** `develop` / `origin/develop @ 87ee9f5ff0ba17cd4ce07fe12471fc8c0ecb28f3` *(contains `integration/day131-133 @ 18f32fee58f37109593d47f93e79c231913e55ad`, reconciliation `bd4e94a0e14df17afaaf2418399b8293f8cbb20a`)*
- **Active Feature Branch (Days 134–137 Only):** `feature/dj/day134-137`
- **Authorization Boundary:**
  - **Batch 1 — Days 134–137 (4 days):** **AUTHORIZED** assessment, remediation design, reproducibility diagnostics, and read-only readiness verification only. No protected-file edits (`ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/llm/provider_contract.py`), no Migration `014`/`015+`, and no Idempotency Option A/B1/B2 implementation.
  - **Batch 2 — Days 138–140 (3 days):** **ADVISORY RECOMMENDATIONS ONLY — NOT AUTHORIZED AND NOT STARTED.** No code edits, branches, migrations, or execution permitted for Days 138–140 without explicit Project Owner approval.
- **Evidence Sources Inspected:**
  - [day131-133_central_integration_report.md](../integration/day131-133_central_integration_report.md) (`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`)
  - [day131-133_DJ_implementation_report.md](../integration/day131-133_DJ_implementation_report.md)
  - [day131-133_Pranjal_implementation_report.md](../integration/day131-133_Pranjal_implementation_report.md)
  - [day131-133_Shreyash_implementation_report.md](../integration/day131-133_Shreyash_implementation_report.md)
  - [Phase5_Idempotency_Concurrency_ADR.md](../architecture/Phase5_Idempotency_Concurrency_ADR.md) (`ADR-P5-IDEM-002`)
  - [Phase5_Idempotency_OptionA_Proposal.md](../architecture/Phase5_Idempotency_OptionA_Proposal.md) (v1)
  - [Week20_DJ_Daily_Plan.md](./Week20_DJ_Daily_Plan.md)
- **Chronology Note:** Created and committed on `feature/dj/day134-137` **prior to** any Days 134–137 implementation changes.
- **Separate Developer Plan:** Covers DJ only. Does not duplicate or substitute for Pranjal's or Shreyash's Week 21 plans.

---

## Batch 1 — Authorized Window (Days 134–137 · 4 Days)

### Day 134 — Downstream URI Credential Redaction Deep Audit (`URI-DOWNSTREAM-132`)

1. **Objectives:** Trace URI credential data flows end-to-end across all eight downstream sanitizers and both output gates; produce a complete, PO-reviewable remediation design and exact patch proposal without modifying protected `backend/app/llm/provider_contract.py` or circumventing its protection via coupled helpers.
2. **Implementation / Assessment Steps:**
   - Inspect all eight downstream sanitizers: `logging.sanitize_log_text`, `llm.provider_contract.scrub_llm_error_message` *(read-only)*, `core.threat_sanitization.sanitize_embedding_text`, `sanitize_untrusted_threat_text`, `sanitize_untrusted_markdown_text`, `events.normalizer.redact_sensitive_text`, `specialists.contracts.sanitize_untrusted_specialist_text`, and `agents.contracts.sanitize_agent_error_message`.
   - Trace ingress (`http_contracts.py::_contains_inline_secret`) → logging → model/DTO construction → specialist execution → provider error handling → `AgentResultEnvelope` / `validate_specialist_output` / `validate_upstream_result_for_handoff` output gates.
   - Verify exact failure mechanism for percent-encoded usernames/passwords, encoded `@` (`%40`), repeated encoding (`1x..10x`), malformed percent sequences (`%ZZ`, `%FF`, `%C0%AF`, `%2`), empty usernames (`redis://:pass@`), encoded delimiters (`%20`, `%23`, `%2F`, `%3F`, `%0A`, `%3A`, `%25`), and Unicode passwords.
   - Author standalone remediation design + unified patch proposal + 8-sanitizer × 2-gate regression matrix; confirm `URI-DOWNSTREAM-132` stays `OPEN`/`BLOCKED` pending PO authorization.
3. **Expected Files / Modules:**
   - Read-only: `backend/app/llm/provider_contract.py`, `backend/app/core/logging.py`, `backend/app/core/threat_sanitization.py`, `backend/app/events/normalizer.py`, `backend/app/agents/specialists/contracts.py`, `backend/app/agents/contracts.py`, `backend/app/agents/http_contracts.py`, `backend/app/agents/specialists/handoff_security.py`.
   - New: `docs/security/architecture/URI_Downstream_Redaction_Remediation_Proposal.md`.
4. **Dependencies:** Pranjal (specialist data-flow review & adversarial test matrix alignment); Project Owner (authorization before modifying protected `backend/app/llm/provider_contract.py`).
5. **Security Considerations:** Zero edits to `backend/app/llm/provider_contract.py` and zero indirect bypass through `threat_sanitization.py` or `normalizer.py`. Do not introduce divergent redaction policies or weaken the 5-pass fail-closed ingress contract.
6. **Deliverables:** Complete remediation design, exact proposed patch diff, ReDoS/false-positive analysis, and 8-sanitizer + 2-gate regression test matrix.
7. **Acceptance Criteria:** Every reported case covered with exact file:line citations, root cause, proposed patch, risk, and test specification; zero protected-file edits; finding honestly left `OPEN`/`BLOCKED`.
8. **Tests:** Re-run empirical probe and `test_day131_uri_redaction_and_summary_audit.py` + `test_day132_uri_redaction_audit.py` (`STATIC` / `FIXTURE`).
9. **Risks / Blockers:** Protected-file governance blocks immediate patch; aggressive percent-decoding in logs risks over-redacting benign `%` strings without token-scoped matching.

---

### Day 135 — Idempotency ADR Revised Assessment (`ADR-P5-IDEM-002`, Option A v2)

1. **Objectives:** Independently reproduce baseline `IdempotencyLedger` defects, address all eight risks (`IDEM-OPT-A-01..08`) in a revised technical proposal (Option A v2) with explicit trade-offs and failure semantics, **without implementing** Option A, B1, or B2.
2. **Implementation / Assessment Steps:**
   - Re-verify existing baseline characterization suites (`test_day128_idempotency_concurrency.py` and `test_day132_idempotency_option_a_review.py`).
   - Design canonical SHA-256 request fingerprinting (`IDEM-OPT-A-01`), including key-order, float normalization, `agent_id`, `task_type`, `payload`, and timeout/retry limits.
   - Design two-tier per-tenant + global `_inflight` and `_store` quotas (`IDEM-OPT-A-02`).
   - Replace `id(loop)` with `weakref.ref(loop)` identity checking (`IDEM-OPT-A-03`).
   - Specify `model_copy(deep=True)` on cache hits and follower fan-out (`IDEM-OPT-A-04`).
   - Formalize `waiter_count` `try/finally`, leader vs follower `CancelledError`, and `waiter_count == 0` exception draining (`IDEM-OPT-A-05`).
   - Specify `chain:` / `task:` namespaced step keys with agent/task fingerprint (`IDEM-OPT-A-06`).
   - Formalize retryable-failure non-caching + explicit exclusion of `TENANT_ISOLATION_VIOLATION` / authorization denials (`IDEM-OPT-A-07`).
   - Reaffirm `--workers 1` single-process boundary and compare against gated B1 (Redis) and B2 (PostgreSQL `015+`) (`IDEM-OPT-A-08`).
3. **Expected Files / Modules:**
   - Read-only: `backend/app/agents/communication.py`, `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md`, `docs/security/architecture/Phase5_Idempotency_OptionA_Proposal.md`.
   - New: `docs/security/architecture/Phase5_Idempotency_OptionA_v2_Proposal.md` *(preserves v1 intact for audit traceability)*.
4. **Dependencies:** Pranjal (adversarial risk sign-off); Project Owner (approval before any implementation).
5. **Security Considerations:** Zero edits to `communication.py`, Redis, PostgreSQL, or migrations (`014`/`015+`). Preserve `advisory_only=True` and `action_authorization_granted=False`.
6. **Deliverables:** Complete Option A v2 proposal resolving all 8 design risks at the specification level, updated state machine, retention/eviction/resource-exhaustion semantics, and 12-case acceptance test matrix.
7. **Acceptance Criteria:** All 8 risks explicitly mapped to design mechanisms, trade-offs, failure modes, and tests; zero code/persistence/DDL edits.
8. **Tests:** Run `test_day128_idempotency_concurrency.py` and `test_day132_idempotency_option_a_review.py` (`MOCKED`).
9. **Risks / Blockers:** Implementation remains blocked pending PO approval; Option B2 remains blocked by `SCH-71-01` (`014`) + `015+`.

---

### Day 136 — HTTP 429 / 504 Reproducibility & Safe Diagnostics

1. **Objectives:** Diagnose why host loopback `127.0.0.1:6379` returned EOF (`b''`) while `autosoc_redis` responded `PONG`, enhance staging probe diagnostics (non-destructive, zero default changes), add backend diagnostic regression tests, and document the exact browser E2E launcher contract for Shreyash.
2. **Implementation / Assessment Steps:**
   - Inspect `backend/app/core/rate_limit.py`, `backend/app/services/redis_client.py`, `backend/scripts/run_staging_429_504_probe.py`, and Shreyash's `frontend/scripts/staging-phase5-day133-429-504-e2e.cjs`.
   - Capture live Docker vs Windows loopback diagnostics (`docker exec autosoc_redis redis-cli PING`, TCP EOF check, `RedisService.check_rate_limit()` fail-open behavior).
   - Enhance `backend/scripts/run_staging_429_504_probe.py` with a pre-flight raw Redis RESP `PING` check that classifies host loopback failures accurately as `BLOCKED` (instead of ambiguous `[200, 200, 200]` failure) and checks minute-boundary rollover headroom (`>= 5s` remaining in window before bursting), while keeping fail-open behavior and defaults unchanged.
   - Add `backend/tests/test_day136_rate_limit_and_probe_diagnostics.py` verifying fail-open behavior when Redis returns EOF/error, `Retry-After` calculation on over-limit outcomes, tenant-scoped key isolation, and probe Redis-`PING` classification (`MOCKED` / `FIXTURE`).
   - Document the exact HTTP control/staging contract needed by Shreyash's `staging-phase5-day133-429-504-e2e.cjs` so a reproducible launcher can be committed cleanly.
3. **Expected Files / Modules:**
   - Read-only: `backend/app/core/rate_limit.py`, `backend/app/services/redis_client.py`, `backend/app/core/config.py`, `backend/main.py`, `frontend/scripts/staging-phase5-day133-429-504-e2e.cjs`.
   - Modified: `backend/scripts/run_staging_429_504_probe.py`.
   - New: `backend/tests/test_day136_rate_limit_and_probe_diagnostics.py`.
4. **Dependencies:** Shreyash (aligning reproducible browser E2E launcher contract; no edits to `frontend/`).
5. **Security Considerations:** Zero edits to default/production rate limits (`1000`, `10`), fail-open behavior, auth, RBAC, CORS, or `main.py`. Never claim `LIVE` `429` passed if Redis is unreachable or fails open. Never equate `CONTROLLED_LOCAL_SERVER` `504` with live app `504`.
6. **Deliverables:** Diagnostic probe enhancement, backend unit/diagnostic regression tests, documented launcher contract for Shreyash, and honest live/blocked evidence record.
7. **Acceptance Criteria:** Default settings invariance verified; probe accurately reports `BLOCKED` when `127.0.0.1:6379` returns EOF (and `LIVE` only when real Redis increments and emits `429` + `Retry-After`); new diagnostic tests pass (`exit 0`).
8. **Tests:** `test_day136_rate_limit_and_probe_diagnostics.py` (`MOCKED` / `FIXTURE`), `run_staging_429_504_probe.py --mode all` (`BLOCKED` / `CONTROLLED_LOCAL_SERVER` / `LIVE` depending on live Redis state), raw socket `PING` (`LIVE`).
9. **Risks / Blockers:** Windows WSL2/Docker loopback port-forward EOF (`REDIS-HOST-LOOPBACK-EOF-133`) may persist until Docker Desktop/WSL2 networking is refreshed externally by the operator; do not silently restart containers or alter host infrastructure.

---

### Day 137 — Model Readiness Assessment, Regression Verification & Handover Report

1. **Objectives:** Inspect `check_model_readiness.py` and Ollama configuration (no downloads/changes), verify accurate `BLOCKED` / `PARTIAL_BLOCKED` / `METADATA_READY_UNVERIFIED` / `inference_executed=false` classifications, document a reproducible high-RAM verification procedure, run focused/Phase 5/governance verification, and deliver the Day 134–137 implementation report.
2. **Implementation / Assessment Steps:**
   - Read full `backend/scripts/check_model_readiness.py` and `backend/app/core/config.py` Ollama settings.
   - Run `check_model_readiness.py` (default, `--model llama3.2:latest --require-ready`, and `--model all-minilm:latest --require-ready` read-only) and verify `inference_executed=false` on blocked/metadata-only outcomes.
   - Confirm timeout/unavailable/partial-readiness classification logic in `check_model_readiness.py` and `test_day129_model_readiness_preflight.py`.
   - Document exact step-by-step high-RAM host verification procedure (prerequisites, gate command, controlled completion/embedding probe, evidence capture).
   - Run `compileall`, Day 131–136 focused bundle, Phase 5 non-live regression (split cleanly into batches to avoid Windows `0xC0000409`), static governance/invariant audit, and protected-file diff check.
   - Author `docs/security/integration/day134-137_DJ_implementation_report.md`, commit cleanly, and push ONLY to `origin/feature/dj/day134-137`.
3. **Expected Files / Modules:**
   - New: `docs/security/integration/day134-137_DJ_implementation_report.md`.
   - Read-only: `backend/scripts/check_model_readiness.py`, `backend/app/core/config.py`.
4. **Dependencies:** None (read-only host diagnostics).
5. **Security Considerations:** Zero model pulls/deletes, zero forced loads, zero RAM-gate bypasses, zero live inference claims without completed inference evidence.
6. **Deliverables:** Model readiness report, high-RAM verification runbook, complete 13-section handover report, and clean pushed `origin/feature/dj/day134-137`.
7. **Acceptance Criteria:** All 13 required report sections populated accurately; exact per-invocation test tables; `0` protected-file diffs; `0` unauthorized merges.
8. **Tests:** `compileall`, focused Day 128–136 bundle, Phase 5 non-live batches, `check_model_readiness.py`, governance/AST audit, `git diff --check`.
9. **Risks / Blockers:** `RAM-HOST-01` continues to block `llama3.2:1b`, `llama3.2:latest`, and `nomic-embed-text:latest` on host `DJ` (`7,879.9 MB` total RAM).

---

## Batch 2 — Advisory Second Batch Only (Days 138–140 · NOT Authorized / NOT Started)

> **STRICT BOUNDARY:** The items below are planning recommendations only. Do **not** begin implementation, create branches, modify files, or execute changes for Days 138–140 without explicit Project Owner authorization.

### Day 138 — PO-Gated Unified Downstream URI Redaction Patch *(Advisory)*
- **Objective:** Apply the approved unified bounded decode-check-redact patch across `logging.py`, `provider_contract.py` *(only with explicit PO approval)*, `threat_sanitization.py`, `normalizer.py`, `specialists/contracts.py`, and `agents/contracts.py`.
- **Dependencies:** Explicit PO sign-off on `URI_Downstream_Redaction_Remediation_Proposal.md` and `backend/app/llm/provider_contract.py`.
- **Deliverables / Acceptance:** Flip all characterization tests in `test_day131_uri_redaction_and_summary_audit.py` and `test_day132_uri_redaction_audit.py` to assert zero leaks across all 8 sanitizers and both output gates; full Phase 1–5 regression green.
- **Risks:** Shared Phase 1–5 sanitization changes; monitor benign `%` false positives and ReDoS bounds.

### Day 139 — PO-Gated `ADR-P5-IDEM-002` Option A v2 Implementation *(Advisory)*
- **Objective:** Implement the approved Option A v2 single-process `asyncio.Future` coalescing design (`--workers 1` enforced) inside `backend/app/agents/communication.py`, closing `IDEM-OPT-A-01..08`.
- **Dependencies:** Explicit PO approval of `Phase5_Idempotency_OptionA_v2_Proposal.md` (quotas, TTL, rejection caching policy, `--workers 1`).
- **Deliverables / Acceptance:** Full 12-case deterministic async race, fingerprint-mismatch, per-tenant quota, `weakref`, deep-copy, cancel-cleanup, step-key namespace, and retryable-error test suite passing.
- **Risks:** Subtle async cancellation/exception races; `--workers > 1` remains unsupported until Option B1/B2.

### Day 140 — Live Redis `429` Browser E2E, Minor Hardening & High-RAM Validation *(Advisory)*
- **Objective:** Execute live Redis-backed `429` Edge CDP E2E once host `127.0.0.1:6379` is healthy and Shreyash commits the reproducible launcher; address `FLATTEN-NESTED-REF-131`, `SINGLE-STEP-DELIM-131`, `SPECIALIST-REGEX-DUP`; run high-RAM live model and deselected Phase 5/Phase 3–4 live checks if a `>= 4 GB` free-RAM host is available.
- **Dependencies:** Healthy `127.0.0.1:6379` `PING` → `PONG`, committed E2E launcher, and `>= 4 GB` free-RAM host.
- **Deliverables / Acceptance:** Unintercepted `fetchInterceptionUsed=false` live Redis `429` evidence, clean `check_model_readiness.py --require-ready` exit `0` with captured inference evidence, and updated central readiness matrix.
- **Risks:** External host/Docker/RAM dependencies may remain blocked and must stay honestly classified.
