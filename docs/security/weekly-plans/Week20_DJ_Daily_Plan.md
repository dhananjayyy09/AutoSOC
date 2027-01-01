# AutoSOC — Week 20 Daily Implementation Plan (DJ)

- **Developer / Ownership:** DJ — Backend Architecture, Orchestration, AI Infrastructure and DevOps
- **Phase / Week:** Phase 5 — Multi-Agent System · Week 20 · Days 127–133 *(strictly 4+3 cadence)*
- **Verified Baseline:** `develop` / `origin/develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` *(contains `integration/day124-126 @ 3e596da` and reconciliation `b3a0d53`)*
- **Active Feature Branch (Days 127–130 Only):** `feature/dj/day127-130`
- **Authorization Boundary:**
  - **Batch 1 — Days 127–130 (4 days):** **AUTHORIZED** implementation window (backend correlation ID alignment, idempotency concurrency assessment & ADR, model readiness preflight, regressions & handover).
  - **Batch 2 — Days 131–133 (3 days):** **ADVISORY RECOMMENDATIONS ONLY — NOT AUTHORIZED AND NOT STARTED.** No branch creation, code edits, migrations, or execution permitted for Days 131–133 without explicit Project Owner approval.
- **Evidence Sources Inspected:**
  - [day124-126_central_integration_report.md](./day124-126_central_integration_report.md) (`SEC-124-01..07`, `RAM-HOST-01`, `ENV-89-01`, `ENV-71-01`, `PERSIST-P5-01`, `SCH-71-01`, `UX-PAYLOAD-FORM-01`, `SUMMARY-INJ-UX-01`)
  - [day124-126_DJ_implementation_report.md](./day124-126_DJ_implementation_report.md)
  - [day124-126_Pranjal_implementation_report.md](./day124-126_Pranjal_implementation_report.md)
  - [day124-126_Shreyash_implementation_report.md](./day124-126_Shreyash_implementation_report.md)
  - [Phase5_Persistence_ADR.md](../architecture/Phase5_Persistence_ADR.md) (`ADR-P5-PERSIST-001`)
- **Chronology & Integrity Note:** This standalone plan document was requested **after** DJ's Days 127–130 commits (`8a89d2d`, `e96b8b3`, `27c76bb`, `4798085`) had already been created and pushed on `feature/dj/day127-130`. In accordance with non-destructive Git governance, **no history rewriting or rebasing was performed**, and this plan records the actual Week 20 4+3 design grounded in baseline `cbdccaa` plus honest deviation tracking inside [day127-130_DJ_implementation_report.md](./day127-130_DJ_implementation_report.md).
- **Separate Developer Plan:** Covers DJ only. Does not duplicate or substitute for `Week20_Pranjal_Daily_Plan.md` or `Week20_Shreyash_Daily_Plan.md`.

---

## Batch 1 — Authorized Implementation Window (Days 127–130 · 4 Days)

### Day 127 — Canonical Correlation ID Contract Alignment (`SEC-124-05`)

1. **Objectives:** Eliminate the validation mismatch between `backend/app/core/logging.py` (`^[A-Za-z0-9._-]{1,64}$`) and `backend/app/agents/contracts.py` (`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`) so HTTP middleware, logging, Kafka DLQ contracts, and Phase 5 envelopes share one canonical ASCII contract.
2. **Recommended Implementation Tasks:**
   - Audit every occurrence of `normalize_correlation_id`, `_VALID_CORRELATION_ID_RE`, `CORRELATION_ID_HEADER`, and `X-Correlation-ID` across `backend/app/`.
   - Define `CANONICAL_CORRELATION_ID_RE` (`re.ASCII`, 2–64 chars, alphanumeric start, allowing `._:-`) and `is_valid_correlation_id()` in `backend/app/core/logging.py` (rejecting control chars and surrounding whitespace before regex check).
   - Keep `_VALID_CORRELATION_ID_RE` as an alias for backwards import compatibility.
   - Reuse the single compiled regex object across `agents/contracts.py`, `agents/communication.py`, `agents/http_contracts.py`, and `api/v1/endpoints/agents.py`.
   - Preserve reject-and-replace (`uuid.uuid4().hex`) in HTTP middleware/logging and `ValidationError` rejection without input reflection in DTOs.
   - Add focused regression tests covering all edge cases.
3. **Expected Files or Modules Affected:**
   - `backend/app/core/logging.py`
   - `backend/app/agents/contracts.py`
   - `backend/app/agents/communication.py`
   - `backend/app/agents/http_contracts.py`
   - `backend/app/api/v1/endpoints/agents.py`
   - `backend/tests/test_day127_correlation_id_contract.py` *(new)*
4. **Dependencies on Other Developers:**
   - *Pranjal:* Confirm `backend/app/agents/specialists/contracts.py::_STRICT_ASCII_ID_RE` remains aligned (already `^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`, `re.ASCII`).
   - *Shreyash:* Confirm `frontend/src/lib/agents-api.ts::STRICT_ASCII_ID_RE` remains aligned (already matches verbatim).
5. **Security and Architectural Considerations:**
   - Prevent CR/LF log injection, Bidi overrides (`\u202e`), Unicode homoglyphs (`re.ASCII`), trailing newlines (`fullmatch` + pre-strip control-char check), and disclosure of untrusted input in error messages or headers.
   - Explicitly document compatibility implications: stricter rejection of `1-char` / leading-punctuation / whitespace-padded IDs; intentional allowance of ASCII `:` after first char to align with Phase 5.
6. **Expected Deliverables:**
   - Single canonical regex object imported across middleware, logging, Kafka, and Phase 5.
   - Focused regression test suite `test_day127_correlation_id_contract.py`.
   - One dedicated Day 127 Git commit on `feature/dj/day127-130`.
7. **Acceptance Criteria:**
   - Identical compiled regex object verified (`is` identity) across all 5 modules.
   - `1-char`, leading-punctuation, empty/whitespace, overlong (`>=65`), Unicode, control-char, and malformed IDs replaced safely in logging/middleware and rejected in `AgentTaskEnvelope` with zero input echo.
   - Valid `2–64` char alphanumeric-leading IDs (including `:`) propagate identically across `X-Request-ID`, `X-Correlation-ID`, body `correlation_id`, and Kafka DLQ metadata.
8. **Testing and Verification Strategy:**
   - `pytest` on `test_day127_correlation_id_contract.py`, `test_phase1_observability_day16.py`, `test_phase1_reliability_day19.py`, and `test_core.py` (including raw ASGI scope bytes for non-ASCII / CRLF headers).
9. **Potential Risks and Blockers:**
   - Phase 1–2 tests or Kafka tests could unexpectedly depend on `1-char` IDs or colon rejection (mitigated by pre-edit repo-wide test scan).
   - `httpx` client encodes headers as strict ASCII, requiring raw ASGI scope invocation to test non-ASCII header bytes.

---

### Day 128 — Idempotency Concurrency Assessment & ADR (`ADR-P5-IDEM-002`)

1. **Objectives:** Empirically reproduce and characterize `IdempotencyLedger` concurrency and failure-caching behavior, evaluate single-process in-flight locking, and author a standalone architecture decision record comparing Option A vs Option B without implementing persistence or DDL.
2. **Recommended Implementation Tasks:**
   - Inspect `IdempotencyLedger` and `AgentCommunicationBroker.dispatch_task()` (`backend/app/agents/communication.py`).
   - Write characterization tests reproducing sequential deduplication, concurrent `await`-yield duplicate race, cross-tenant isolation, LRU eviction, `LEDGER-TRUTHY-118`, unconditional caching of retryable `UNAVAILABLE` failures, and chained partial-failure replay.
   - Evaluate safety/edge cases of bounded per-key `asyncio.Future` coalescing (`asyncio.shield()`, leader cancellation, exception cleanup, memory cap, event-loop affinity).
   - Author standalone ADR `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md` (`ADR-P5-IDEM-002`) comparing Option A (improved single-process in-memory) vs Option B1 (Redis `SET NX PX` lease) vs Option B2 (PostgreSQL Migration `015+`), documenting consistency, failure handling, restart behavior, tenant isolation, concurrency, operational complexity, testing implications, and trade-offs.
3. **Expected Files or Modules Affected:**
   - `backend/tests/test_day128_idempotency_concurrency.py` *(new)*
   - `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md` *(new)*
   - *(Read-only: `backend/app/agents/communication.py`, `docs/security/architecture/Phase5_Persistence_ADR.md`)*
4. **Dependencies on Other Developers:**
   - *Project Owner:* Decision gate before implementing Option A or gated Option B1/B2.
   - *Pranjal:* Future adversarial cancellation/poisoning review if Option A or B is approved.
5. **Security and Architectural Considerations:**
   - Do **not** implement Redis/PostgreSQL persistence, create SQL migrations, modify `014`, or touch protected `Decisions.md`, `ChangeLog.md`, or `Flow.md`.
   - Never claim distributed or single-flight guarantees from the current in-memory ledger.
   - Explicitly flag the risk of caching retryable `503`/`504` failures until LRU eviction.
6. **Expected Deliverables:**
   - Characterization test suite reproducing current race and caching semantics.
   - Standalone `ADR-P5-IDEM-002` with comparison matrix, recommendation, and trade-offs.
   - One dedicated Day 128 Git commit on `feature/dj/day127-130`.
7. **Acceptance Criteria:**
   - Concurrent race deterministically reproduced (`calls == 2`, `deduplicated == [False, False]`).
   - Transient-failure caching and chained replay empirically verified.
   - ADR explicitly covers all required dimensions and confirms zero persistence/DDL changes.
8. **Testing and Verification Strategy:**
   - `pytest backend/tests/test_day128_idempotency_concurrency.py -q --tb=short` (classified `MOCKED`).
9. **Potential Risks and Blockers:**
   - Fast synchronous handlers mask the race (mitigated by `asyncio.Event` barrier + `await asyncio.sleep(0.05)`).
   - Risk of reusing one handler counter across unrelated sub-assertions (mitigated by isolated registry/counter per sub-case).

---

### Day 129 — Model Execution Environment & Infrastructure Readiness (`RAM-HOST-01`)

1. **Objectives:** Document reproducible host RAM and model resource requirements for AutoSOC's configured Ollama models and provide a non-invasive, read-only preflight checker that strictly classifies unavailable or RAM-constrained models as `BLOCKED`.
2. **Recommended Implementation Tasks:**
   - Inspect installed Ollama models, quantization levels, sizes, version, and host free RAM read-only (`GET /api/tags`, `GET /api/version`, OS memory API) without downloading models or running inference.
   - Establish conservative free-RAM budgets (`>= 3,584 MB` / 3.5 GB for `llama3.2:latest`, `>= 2,560 MB` for `llama3.2:1b`, `>= 1,024 MB` for `nomic-embed-text:latest`, `>= 512 MB` for `all-minilm:latest`).
   - Implement stdlib-only CLI/module `backend/scripts/check_model_readiness.py` supporting `--base-url`, `--model`, and `--require-ready` (exit code `2` when blocked).
   - Ensure status is strictly `BLOCKED` or `METADATA_READY_UNVERIFIED` (`inference_verified=False`).
   - Add mocked unit tests verifying every branch.
3. **Expected Files or Modules Affected:**
   - `backend/scripts/check_model_readiness.py` *(new)*
   - `backend/tests/test_day129_model_readiness_preflight.py` *(new)*
   - *(Read-only: `backend/app/core/config.py`, `backend/app/llm/` — zero edits)*
4. **Dependencies on Other Developers:**
   - *Pranjal:* Host model-parity awareness (`ENV-89-01` — `llama3.2:1b` & `nomic-embed-text:latest` absent on Pranjal's workstation).
   - *Project Owner:* Future provisioning decision if live `1b`/`3.2B` inference benchmarking is required.
5. **Security and Architectural Considerations:**
   - Zero new dependencies (stdlib only), zero outbound internet calls, zero model downloads, zero forced OOM loads, zero changes to LLM feature-flag defaults (`LLM_ENABLED=False`), zero edits to `backend/app/llm/`.
   - Never equate `/api/tags` metadata reachability with verified live inference.
6. **Expected Deliverables:**
   - Read-only `backend/scripts/check_model_readiness.py` utility.
   - Unit test suite `backend/tests/test_day129_model_readiness_preflight.py`.
   - Live central-host JSON preflight capture distinguishing `METADATA_READY_UNVERIFIED` vs `BLOCKED`.
   - One dedicated Day 129 Git commit on `feature/dj/day127-130`.
7. **Acceptance Criteria:**
   - Unreachable daemon, missing model, missing RAM telemetry, and free RAM below threshold all return `BLOCKED` (exit `2` under `--require-ready`).
   - Sufficient RAM + installed model returns `METADATA_READY_UNVERIFIED` with `inference_verified=False`.
   - Real host `DJ` preflight runs read-only with zero inference executed.
8. **Testing and Verification Strategy:**
   - `pytest backend/tests/test_day129_model_readiness_preflight.py -q --tb=short` (`MOCKED`).
   - Live read-only runs: `python backend/scripts/check_model_readiness.py` and `--model llama3.2:latest --require-ready` (`LIVE` metadata check).
9. **Potential Risks and Blockers:**
   - Central host `DJ` has `7,879.9 MB` total RAM and `< 1,000 MB` free (`RAM-HOST-01`), blocking `nomic-embed-text:latest`, `llama3.2:1b`, and `llama3.2:latest` from live evaluation.
   - Windows/Linux memory-stat portability handled via `GlobalMemoryStatusEx` + `/proc/meminfo`.

---

### Day 130 — Backend Regression, Governance Audit, Documentation & Handover

1. **Objectives:** Prove end-to-end backend stability, Phase 1–5 regression cleanliness, default-disabled governance locks, and staging-only route gating; produce and push DJ's standalone Days 127–130 implementation report.
2. **Recommended Implementation Tasks:**
   - Run `compileall` across `backend/app`, `backend/main.py`, `backend/scripts`, and `backend/tests`.
   - Run focused Day 127–129 + Phase 1 observability/reliability tests.
   - Run all 25 Phase 5 suites (`-k "not live"`), Phase 1–2 correlation/hardening tests, and 37 Phase 3–4 suites (`-k "not live"`).
   - Verify default `main.app` keeps `44` OpenAPI paths and `6/6` `404` probes, staging-only gate activates solely for `APP_ENV=staging` + `AGENTS_ROUTES_ENABLED=True` (`47` paths), `11/11` code defaults remain `False`, `13` migrations remain untouched, `14/64` MITRE catalog, `22/22` prohibited-action parity, single canonical scheduler, zero prohibited/network imports, and zero protected-file diffs.
   - Record exact commands, host, selection, counts, exit codes, classifications, limitations, and Days 131–133 advisory recommendations in `docs/security/integration/day127-130_DJ_implementation_report.md`.
   - Commit and push `feature/dj/day127-130` to `origin/feature/dj/day127-130` (never `develop` or `main`).
3. **Expected Files or Modules Affected:**
   - `docs/security/integration/day127-130_DJ_implementation_report.md` *(new / updated with plan tracking)*
4. **Dependencies on Other Developers:**
   - None required to close DJ's individual branch; central integration afterward reconciles DJ, Pranjal, and Shreyash reports together.
5. **Security and Architectural Considerations:**
   - Maintain strict host separation (never combine counts across DJ/Pranjal/Shreyash).
   - Never count skipped or deselected items as passed.
   - Preserve `advisory_only=True`, `action_authorization_granted=False`, and default-disabled flags.
6. **Expected Deliverables:**
   - Standalone `docs/security/integration/day127-130_DJ_implementation_report.md` with all 15 sections + plan deviation/tracking addendum.
   - Clean pushed `origin/feature/dj/day127-130` verified via `git ls-remote`.
7. **Acceptance Criteria:**
   - Zero failures and exit `0` across all final executed test/audit suites.
   - `44` default OpenAPI paths / `6/6` `404` probes / `47` staging paths verified.
   - Clean working tree and untouched `develop`/`main`.
8. **Testing and Verification Strategy:**
   - `compileall`, `pytest` (focused + Phase 5 + Phase 1–2 + Phase 3–4), inline Python governance/route-mounting audit, `git diff --name-only` protected-file check, `git diff --check`.
9. **Potential Risks and Blockers:**
   - Low free RAM (`< 1 GB`) slows sequential pytest runs or forces deselection of live `1b`/`3.2B` tests (document honestly as `BLOCKED` / deselected).

---

## Batch 2 — Advisory Recommendations Only (Days 131–133 · 3 Days · NOT Authorized / NOT Started)

> **Authorization Notice:** Days 131–133 below are **planning recommendations only**. Do **NOT** create `feature/dj/day131-133`, modify code, run migrations, or execute tasks until explicitly authorized by the Project Owner.

### Day 131 — *(PROPOSED, NOT Started)* Single-Process In-Flight Idempotency Hardening (`ADR-P5-IDEM-002` Option A)

1. **Objectives:** *(If authorized)* Eliminate the single-process concurrent duplicate race reproduced in Day 128 and stop permanently caching retryable `TIMEOUT`/`UNAVAILABLE` outcomes in `IdempotencyLedger`.
2. **Recommended Implementation Tasks:**
   - Add bounded `_inflight: dict[tuple[str, str], asyncio.Future[AgentResultEnvelope]]` inside `IdempotencyLedger` (with `max_inflight` ceiling failing closed `503`).
   - Update `AgentCommunicationBroker.dispatch_task()` to coordinate leader-follower coalescing using `asyncio.shield()` for waiters and unconditional `finally:` cleanup on completion, exception, or cancellation.
   - Add configurable non-caching policy for retryable `TIMEOUT` / `UNAVAILABLE` statuses (plus optional bounded TTL on cached entries).
   - Explicitly retain the `--workers 1` staging constraint (no distributed claim).
3. **Expected Files or Modules Affected:**
   - `backend/app/agents/communication.py`
   - `backend/app/api/v1/endpoints/agents.py` *(only if surfacing `503` on inflight-cap exhaustion)*
   - `backend/tests/test_day128_idempotency_concurrency.py` *(updated from race reproduction to single-flight verification)*
4. **Dependencies on Other Developers:**
   - *Project Owner:* Explicit approval of `ADR-P5-IDEM-002` Option A.
   - *Pranjal:* Review cancellation/error-poisoning safety semantics and add adversarial multi-request security test cases.
5. **Security and Architectural Considerations:**
   - Cancelled follower must never cancel leader; cancelled leader must wake waiters cleanly and delete `_inflight` entry to prevent deadlock or memory leak.
   - Preserve strict `(tenant_id, idempotency_key)` isolation so cross-tenant waiters never coalesce.
6. **Expected Deliverables:**
   - Hardened `IdempotencyLedger` / `dispatch_task()` with single-flight coalescing and retryable-error non-caching.
   - Updated concurrency/cancellation tests.
7. **Acceptance Criteria:**
   - Concurrent duplicate `await`-yield requests execute exactly once (`calls == 1`, `deduplicated == [False, True]`).
   - Waiter cancellation leaves leader intact; leader cancellation cleans `_inflight`.
   - Retryable `503`/`504` results are not permanently cached.
   - Cross-tenant identical keys never share an in-flight `Future`.
8. **Testing and Verification Strategy:**
   - `MOCKED` `asyncio.gather` race, waiter/leader cancellation, cross-tenant collision, and inflight-cap `503` tests plus full Phase 5 regression.
9. **Potential Risks and Blockers:**
   - Subtle deadlock or leaked future on unhandled `BaseException` paths.
   - Event-loop affinity prevents sharing ledger across threads.

---

### Day 132 — *(PROPOSED, NOT Started)* Dedicated Model Evaluation Readiness & Contract Support

1. **Objectives:** *(If authorized and `>= 16 GB` / `>= 3.5 GB` free RAM host is available)* Execute gated live `llama3.2:1b` / `llama3.2:latest` inference benchmarks using `check_model_readiness.py --require-ready`, and support Shreyash/Pranjal contract alignment (`HuntQueryDTO`, `isSafeEvidenceRef`, `summary` scanning policy).
2. **Recommended Implementation Tasks:**
   - Gate any live completion run on `python backend/scripts/check_model_readiness.py --model <name> --require-ready` returning exit `0`.
   - Record real latency, token count, structured-output validity, and timeout behavior separately per model and host (leaving `LLM_ENABLED=False` default).
   - Provide backend DTO/serializer support if Pranjal recommends adding `summary` heuristic telemetry (`SUMMARY-INJ-UX-01`) and verify Shreyash's optional `HuntQueryDTO`/`payload.iocs` UI payloads against live staging HTTP.
   - Clean up benign `httpx._content.py:204` deprecation warnings in `test_day125` if prioritized.
3. **Expected Files or Modules Affected:**
   - `backend/tests/test_day125_live_staging_specialist_verification.py` *(low-priority warning cleanup only, if approved)*
   - `backend/app/agents/http_contracts.py` *(only if `SUMMARY-INJ-UX-01` serializer contract is approved)*
   - Day 131–133 DJ report / benchmark artifact *(when authorized)*
4. **Dependencies on Other Developers:**
   - *Project Owner:* Host provisioning (`>= 3,584 MB` free RAM) and model-mirroring decision (`ENV-89-01`).
   - *Pranjal:* Policy decision on `summary` heuristic prompt-injection scanning (`SUMMARY-INJ-UX-01`) and adversarial evaluation of live completion outputs.
   - *Shreyash:* Optional `UX-PAYLOAD-FORM-01` form inputs and `isSafeEvidenceRef()` parity mirror.
5. **Security and Architectural Considerations:**
   - Never lower RAM safety thresholds merely to force a pass; leave blocked models classified `BLOCKED`.
   - Preserve `LLM_ENABLED=False` and zero unapproved model downloads or external API providers.
6. **Expected Deliverables:**
   - Evidence-backed live model benchmark matrix (or honest `BLOCKED` record if host RAM remains `< 3.5 GB`).
   - Verified cross-developer API contract support for `UX-PAYLOAD-FORM-01` / `SUMMARY-INJ-UX-01`.
7. **Acceptance Criteria:**
   - Actual inference completes cleanly with finite tokens and validated structured output on a `>= 3.5 GB` free-RAM host (or honestly remains `BLOCKED`).
   - Zero regression in default `44` paths / `11/11` disabled defaults.
8. **Testing and Verification Strategy:**
   - `check_model_readiness.py --require-ready` preflight gate, live isolated-staging API/model smoke tests (`LIVE`), and contract tests for any approved serializer adjustment.
9. **Potential Risks and Blockers:**
   - `RAM-HOST-01` remains blocking unless host RAM is reclaimed or a `>= 16 GB` host is supplied.
   - `llama3.2:1b` (`Q8_0`) vs `3.2B` (`Q4_K_M`) accuracy/latency variance.

---

### Day 133 — *(PROPOSED, NOT Started)* Persistence Decision Gate, Week 20 Closeout & Central Integration Prep

1. **Objectives:** *(If authorized)* Facilitate formal Project Owner disposition on `ADR-P5-PERSIST-001` / `ADR-P5-IDEM-002` Option B1 (Redis) vs B2 (PostgreSQL `015+` / `SCH-71-01`), reconcile standalone Week 20 evidence, and prepare clean handover for Week 20 central integration.
2. **Recommended Implementation Tasks:**
   - Draft Project Owner decision record summarizing approved vs deferred persistence scope (no Redis/PG implementation or DDL unless explicitly approved).
   - Run full Phase 5 + Phase 3–4 non-live regression, live staging HTTP verification (`exit 0`, clean teardown), and full governance/protected-file checks.
   - Package DJ's standalone Day 131–133 implementation report and cross-check shared contracts (`HuntQueryDTO`, `CANONICAL_CORRELATION_ID_RE`, `is_safe_evidence_ref`, `22/22` actions) ahead of Week 20 central integration.
3. **Expected Files or Modules Affected:**
   - `docs/security/architecture/Phase5_Persistence_ADR.md` *(status update only if signed off)*
   - `docs/security/integration/day131-133_DJ_implementation_report.md` *(only once authorized)*
4. **Dependencies on Other Developers:**
   - *Project Owner:* Explicit decision on `SCH-71-01` (Migration `014`) and multi-worker persistence (`Option B1` vs `B2` vs stay on `Option A`).
   - *Pranjal & Shreyash:* Aligned Week 20 Day 131–133 security and frontend handover reports ready for central integration.
5. **Security and Architectural Considerations:**
   - Keep `develop`/`main` untouched until central integration passes and Project Owner approves promotion.
   - Do **not** begin Phase 6 Explainability & Evidence Layer.
6. **Expected Deliverables:**
   - Signed persistence decision record (or explicit deferral).
   - Complete Week 20 DJ closeout report and regression evidence ready for central integration.
7. **Acceptance Criteria:**
   - All authorized Day 131–133 tasks verified with exit `0`, zero regressions, zero unapproved DDL/flags/dependencies, and clean Git handover.
8. **Testing and Verification Strategy:**
   - Full Phase 5 + Phase 3–4 regression (`compileall`, `pytest`), live isolated staging HTTP (`127.0.0.1:18001` exit `0`), `verify.py`, and governance/protected-file audit.
9. **Potential Risks and Blockers:**
   - Delayed Project Owner approval on `SCH-71-01` keeps Migration `014` and PostgreSQL Option B2 blocked.
   - Unresolved host `RAM-HOST-01` leaves `3.2B`/`1b` benchmarking deferred.

---

## Cross-Developer Dependency Summary (Week 20)

| Dependency | From | To | Window | Status |
|---|---|---|---|---|
| `CANONICAL_CORRELATION_ID_RE` / `_STRICT_ASCII_ID_RE` alignment | DJ (`8a89d2d`) | Pranjal & Shreyash | Day 127 | Aligned (`2–64` ASCII alnum-leading, `:` allowed) |
| `ADR-P5-IDEM-002` Option A approval & cancellation review | Project Owner + Pranjal | DJ | Days 128 → 131 | Pending approval *(not started)* |
| `ENV-89-01` model parity & `RAM-HOST-01` `>= 3.5 GB` free host | Project Owner | DJ + Pranjal | Days 129 → 132 | Pending host window |
| `UX-PAYLOAD-FORM-01` (`HuntQueryDTO`) & `isSafeEvidenceRef()` parity | DJ (`b3a0d53`) | Shreyash | Days 131–133 | Advisory *(not started)* |
| `SUMMARY-INJ-UX-01` `summary` scanning policy | Pranjal | DJ + Shreyash | Days 131–133 | Advisory *(not started)* |
| `SCH-71-01` (Migration `014`) & Option B1/B2 persistence gate | Project Owner | DJ + Pranjal | Day 133+ | Approval-gated |
