# AutoSOC — Phase 5 · Week 20 · Days 127–130 Central Integration Report

## 1. Executive Summary

- **Project:** AutoSOC — Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Phase / Week / Window:** Phase 5 — Multi-Agent System · Week 20 · Days 127–130 *(strictly bounded; Days 131–133 and Phase 6 NOT started)*
- **Integration Branch:** `integration/day127-130`
- **Verified Starting Baseline:** `develop` / `origin/develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` (`merge: integrate Day 124-126 into develop`)
- **Central Reconciliation Commits:**
  - `eb7185b467d7d8e42058f378c5b5751f2d967a6d` — byte-for-byte relocation of Pranjal & Shreyash Week 20 plans to `docs/security/weekly-plans/`
  - `74e68fa571d5698d8f74f3a5a7740298770c3a66` — central security reconciliation fixing **`SEC-127-URI-DEPTH-01`** (backend + frontend) and **`SEC-124-05`** (`frontend/src/lib/api.ts`) + dedicated regression suites
- **Key Outcomes:**
  - **`SEC-127-URI-DEPTH-01` (`RESOLVED`):** Fixed the off-by-one 3-pass percent-decode loop in **both** `backend/app/agents/http_contracts.py` and `frontend/src/lib/agents-api.ts` (now `_MAX_SECRET_DECODE_PASSES = 5`, checking **after** every decode pass, safe token fallback for malformed `%ZZ`/`%FF` mixed URIs in JS, and fail-closed rejection when decoding still mutates after 5 passes). Raw through `10x` encoded credential URIs return `HTTP 422` without echoing secrets.
  - **`SEC-124-05` (`RESOLVED` across ALL backend & frontend layers):** Independently discovered that while DJ aligned backend logging, middleware, Kafka, and Phase 5 modules to `^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`, **`frontend/src/lib/api.ts:226`** (`VALID_CORRELATION_ID_RE`) still retained `/^[A-Za-z0-9._-]{1,64}$/`. Aligned `api.ts` to match backend and `agents-api.ts` verbatim, locked by static parity + Jest + backend regression.
  - **`SUMMARY-INJ-UX-01`:** Verified all three implementations align with Pranjal's recommended **Option 3 (Combined Policy)** (`_build_handoff_steps()` discards request `summary`, hard `422` checks stay active, UI renders passive untrusted advisory containers + explicit input-surface scope disclosure). Awaiting formal Project Owner sign-off if Option 1 (request-summary heuristic telemetry) is ever desired instead.
  - **`ADR-P5-IDEM-002`:** Independently verified the concurrent duplicate race, retryable-failure caching, tenant isolation, and LRU eviction tests; **no Redis/PostgreSQL persistence or DDL implemented**.
  - **Independent Central Verification (`DJ` host):** Backend `compileall` (`0`), focused Days 127–130 (`164 passed, 1 skipped [RAM-HOST-01]`), 29 Phase 5 suites (`353 passed, 1 skipped [RAM-HOST-01], 8 deselected`), 5 Phase 1–2 suites (`31 passed`), 37 Phase 3–4 suites (`226 passed, 3 skipped, 25 deselected`), `verify.py` (`4/4 OK`), read-only `check_model_readiness.py` (`PARTIAL_BLOCKED`; `--model llama3.2:latest --require-ready` exit `2`), governance (`44` default paths, `6/6` `404` probes, `47` staging paths, `11/11` defaults `False`, `22/22` parity, `REF_REGEX_PARITY=True`, single scheduler, `0` prohibited/network imports, `0` protected-file diffs), frontend `tsc`/`eslint`/`next build 19/19` (`0`), Jest (`99/99` existing suites `699/699` + new parity suite `3/3` = `100` suites / `702` passing), and **unintercepted central Edge CDP E2E (`fetchInterceptionUsed=false`, `12/12` `HTTP 422` probes, `8/8` populated viewports, exit `0`)**.

## 2. Final Integration Status

- **Acceptance Decision:** **`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**
- All critical/medium security items (`SEC-127-URI-DEPTH-01`, `SEC-124-05`, `SEC-124-07`, `SEC-124-01/02/04/06`) are **`RESOLVED`** and independently verified on `integration/day127-130`.
- Remaining limitations (`RAM-HOST-01`, `ENV-89-01`, `ADR-P5-IDEM-002` baseline race/failure-caching, `SUMMARY-INJ-UX-01` PO policy sign-off, live `429`/`504` browser E2E, `payload.detections`/`technique_ids`/`tactic_ids` UI inputs, DJ & Shreyash Week 20 plan chronology deviations, `SCH-71-01` Migration `014`) are transparently documented and traced in Section 17.
- **`develop` and `main` remain untouched.** Do **NOT** merge or begin Days 131–133 / Phase 6 without explicit Project Owner approval.

---

## 3. Verified Baseline and Git Branch Details

| Role / Ref | Branch | Local HEAD | Remote HEAD (`origin`) | Merge Base vs `cbdccaa` | Merge Commit on `integration/day127-130` | Status |
|---|---|---|---|---|---|---|
| Production | `main` | `d03c98fe3490931856c11e2d9af1d7a1b55541c8` | *(untouched)* | — | — | Untouched |
| Development | `develop` | `cbdccaaa396600aacd3b438bdfce07eb6c41ab80` | `cbdccaaa396600aacd3b438bdfce07eb6c41ab80` | — | Base | Untouched |
| Prior integration | `integration/day124-126` | `3e596da578502f3ec0bdd072da884bf28c798618` | *(contained in `cbdccaa`)* | — | Contained | Untouched |
| DJ | `feature/dj/day127-130` | `d597ff050bd8007e54341de8eb2e90be3159a48c` | `d597ff050bd8007e54341de8eb2e90be3159a48c` | `cbdccaa` | `f31f016` | Integrated cleanly |
| Pranjal | `origin/feature/pranjal/day127-130` | N/A *(remote ref)* | `f26d83e98dc70324b5a7388f3e77f6b96293f5a3` | `cbdccaa` | `c854487` | Integrated cleanly |
| Shreyash | `origin/feature/shreyash/day127-130` | N/A *(remote ref)* | `c5b5876dad9dd68cbe2e65aebe0cb482941bbbcf` | `cbdccaa` | `f5edd8e` | Integrated cleanly |
| Central | `integration/day127-130` | `74e68fa571d5698d8f74f3a5a7740298770c3a66` *(+ this report commit)* | Pushed after report commit | `cbdccaa` | `eb7185b`, `74e68fa` | Active integration |

- **Pre-existing Working-Tree Changes Preserved:** At preflight, `integration/day127-130 @ f5edd8e` contained exact byte-for-byte moves of `Week20_Pranjal_Daily_Plan.md` (blob `5163769b8030001c6098b8705c37561b6ee6bb73`) and `Week20_Shreyash_Daily_Plan.md` (blob `4d5e00b003f94721c79d0eeae83d69f94d2de9bf`) from `docs/security/integration/` to `docs/security/weekly-plans/`. Both renames were preserved and committed unmodified in `eb7185b`.
- **Stashes Preserved:** `stash@{0..2}` remained untouched.
- **Unmodified Baseline Confirmed:** All three developer feature branches match their remote HEADs identically with zero modifications by central integration.

---

## 4. Developer Report Review

All three original reports are preserved byte-for-byte on `integration/day127-130`:

| Developer | Report Path | Bytes | SHA-256 Digest | Verified vs Developer Claims |
|---|---|---:|---|---|
| **DJ** | `docs/security/integration/day127-130_DJ_implementation_report.md` | `33,070` | `f904333a4b659dd656fa83033d2fa73137eab2d63fef32d0a6b278cc76c334ea` | **Verified** *(backend correlation ID alignment, `ADR-P5-IDEM-002`, `check_model_readiness.py`, plan deviation disclosed honestly)* |
| **Pranjal** | `docs/security/integration/day127-130_Pranjal_implementation_report.md` | `30,896` | `f7b505a2cd43aa227c8ba1a6515c308220b8db73ca86a20ff6b6601191388636` | **Verified** *(`handoff_security.py` 5-surface hardening, `SEC-127-URI-DEPTH-01` discovery, Option 3 summary assessment, plan committed first)* |
| **Shreyash** | `docs/security/integration/day127-130_Shreyash_implementation_report.md` | `29,600` | `89512bdc181640baf5e0f4479ce69d55e9babdca50eab1fb111972be85918407` | **Verified** *(typed `iocs`/`events`/`hunt_query` UI, `isSafeEvidenceRef` parity, passive summary UX, live E2E; note: `api.ts:226` correlation ID regex lag & `agents-api.ts:305` 3-pass URI loop lag both fixed centrally in `74e68fa`!)* |

*(Note: Developer-reported test totals from Pranjal's `16,004.8 MB` host and Shreyash's `7,484.8 MB` host are recorded as developer-reported context only and are NEVER combined with central `DJ` host test counts.)*

---

## 5. Weekly Plan Verification and Chronology

All three standalone plans now reside in `docs/security/weekly-plans/` with exact `4+3` cadence (Days 127–130 + Days 131–133) and all 9 required subsections per day:

| Developer | Current Path | SHA-256 Digest | Original Plan Commit (on Feature Branch) | First Code Commit | Chronology Verdict | All 7 Days / 4+3 / 9 Sections? |
|---|---|---|---|---|---|---|
| **DJ** | `docs/security/weekly-plans/Week20_DJ_Daily_Plan.md` | `089f31b43e2af6b39208b597b7d6ee1729d1562068b91d55c029281b15aafd99` | `e3ee036` (`2026-12-30 20:25:31 +0530`), moved `d597ff0` | `8a89d2d` (`20:21:16`) | **DEVIATION CONFIRMED** *(committed AFTER implementation; honestly disclosed, no history rewrite)* | **Yes** |
| **Pranjal** | `docs/security/weekly-plans/Week20_Pranjal_Daily_Plan.md` | `6b0fe360c2565537fe73f1b009a428ded590f9bf4e6c56591e85ba385f9ae8a9` | `1992f9e` (`2026-12-31 16:01:26 +0530`), moved centrally `eb7185b` | `3ec7cdf` (`16:08:20`) | **COMPLIANT** *(committed BEFORE implementation)* | **Yes** |
| **Shreyash** | `docs/security/weekly-plans/Week20_Shreyash_Daily_Plan.md` | `b5c97103419736bb5a25edc586f46e49f430761c630aff017fe8d75b3dad0e0c` | `7a95872` (`2026-12-30 20:33:18 +0530`), moved centrally `eb7185b` | `7b6a24d` (`20:27:39`) | **DEVIATION CONFIRMED** *(committed AFTER implementation; honestly disclosed in §17, no history rewrite)* | **Yes** |

*(Original developer plan contents were NOT rewritten or altered during relocation to `docs/security/weekly-plans/`.)*

---

## 6. Commit Reconciliation Details

- **`f31f016`** — `merge: integrate DJ Day 127-130` (`d597ff0`: 7 commits `8a89d2d..d597ff0`, 12 files)
- **`c854487`** — `merge: integrate Pranjal Day 127-130` (`f26d83e`: 3 commits `1992f9e..f26d83e`, 7 files)
- **`f5edd8e`** — `merge: integrate Shreyash Day 127-130` (`c5b5876`: 4 commits `7b6a24d..c5b5876`, 7 files)
- **`eb7185b`** — `chore(docs): relocate Week 20 Pranjal and Shreyash plans to weekly-plans (byte-for-byte)` (2 renames, 0 content edits)
- **`74e68fa`** — `fix(integration): close SEC-127-URI-DEPTH-01 and align frontend api.ts correlation ID regex` (6 files, `+288/-21`)

Zero duplicate commits, zero merge conflicts across developer files, zero overwrites of developer attributions.

---

## 7. Files Changed and Conflict Resolutions

- **Across the 3 merges (`cbdccaa..f5edd8e`):** 26 distinct files (`+6,504 / -33`), **zero file overlap** between DJ, Pranjal, and Shreyash.
- **Central relocation (`eb7185b`):**
  - `docs/security/integration/Week20_Pranjal_Daily_Plan.md` → `docs/security/weekly-plans/Week20_Pranjal_Daily_Plan.md` (`100%`)
  - `docs/security/integration/Week20_Shreyash_Daily_Plan.md` → `docs/security/weekly-plans/Week20_Shreyash_Daily_Plan.md` (`100%`)
- **Central reconciliation (`74e68fa`):**
  - `backend/app/agents/http_contracts.py` — `_MAX_SECRET_DECODE_PASSES = 5`, check **after** each `unquote(..., errors="replace")`, fail closed (`return True`) if still changing after 5 passes.
  - `frontend/src/lib/agents-api.ts` — mirrored `MAX_SECRET_DECODE_PASSES = 5`, safe token-level fallback `safeUnquoteOnce()` for mixed `%ZZ`/`%FF`, fail closed (`return true`) if still changing after 5 passes.
  - `frontend/src/lib/api.ts` — updated `VALID_CORRELATION_ID_RE` from `/^[A-Za-z0-9._-]{1,64}$/` to `/^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/` (`SEC-124-05`).
  - `backend/tests/test_day127_adversarial_validation_expansion.py` — updated `enc_3x`/`enc_4x` assertions from `False` to `True` + added `enc_5x`/`enc_6x`.
  - `backend/tests/test_day127_130_central_integration.py` *(new)* — `0x..10x` URI depth `HTTP 422` non-echo, malformed `%ZZ`/`%FF` URI `422`, static correlation ID regex parity, `SUMMARY-INJ-UX-01` non-forwarding test.
  - `frontend/src/__tests__/day127-130-central-integration-parity.test.ts` *(new)* — frontend `0x..10x` + `%ZZ`/`%FF` + benign URI parity, `SEC-124-07` ref parity, and `api.ts` `extractSafeCorrelationId` edge cases.

---

## 8. `SEC-127-URI-DEPTH-01` Investigation and Disposition

- **Pre-fix Verification (Confirmed Bug in BOTH Backend and Frontend):**
  - `backend/app/agents/http_contracts.py:108-118`: `for _ in range(3):` scanned `0x`, `1x`, `2x`, decoded `3x` → `0x`, and exited without scanning → **`3x`- and `4x`-encoded credential URIs bypassed HTTP ingress (`HTTP 200`)**.
  - `frontend/src/lib/agents-api.ts:305-322`: identical `for (let i = 0; i < 3; i += 1)` off-by-one bug, plus `catch { break; }` on `decodeURIComponent` silently skipped mixed valid+malformed encodings (`postgresql%3A%2F%2Fsvc%3Apass%ZZ%40db`).
- **Central Search of All Decode Sites:** Confirmed only `http_contracts.py` (ingress) and `agents-api.ts` (client) implement URI credential ingress checks; `llm/security_evaluation.py` is downstream prompt-injection scanning (unchanged, `backend/app/llm/` protected).
- **Root Fix Applied (`74e68fa`):** Bounded `_MAX_SECRET_DECODE_PASSES = 5` (6 total scans: raw + 5 decodes), `unquote(..., errors="replace")` (backend) / `safeUnquoteOnce()` (frontend) handling mixed `%ZZ` & invalid UTF-8 `%FF`, **fail closed (`True` → `HTTP 422`)** if still mutating after 5 passes (blocks `6x`, `10x`, arbitrary nesting with zero DoS risk).
- **Verified Benign Allowlist (Zero False Positives):** `https://example.com/status?check=ok`, `curated://d127/alpha/playbook`, `not_a_uri_%ZZ_%2_trailing`, `100%25 ok` all return `False`.
- **Non-Echo Verified:** `validation_exception_handler` strips raw `input`; `fp not in resp.text` asserted across all depths `0x..10x` and malformed variants.
- **Formal Disposition:** **`RESOLVED`** *(verified by `test_day127_130_central_integration.py`, updated `test_day127_adversarial_validation_expansion.py`, `day127-130-central-integration-parity.test.ts`, and live staging E2E negative probes).*

---

## 9. Correlation ID Reconciliation and `SEC-124-05` Disposition

- **Integrated Cross-Layer Audit:**
  - **Aligned before `74e68fa`:** `backend/app/core/logging.py` (`CANONICAL_CORRELATION_ID_RE`), `core/exceptions.py` (`RequestLoggingMiddleware`), `agents/contracts.py`, `agents/communication.py`, `agents/http_contracts.py`, `api/v1/endpoints/agents.py`, `events/kafka_bridge.py`, `events/kafka_contract.py`, `agents/specialists/contracts.py`, `frontend/src/lib/agents-api.ts` (`STRICT_ASCII_ID_RE`).
  - **Lagging site discovered centrally:** `frontend/src/lib/api.ts:226` (`VALID_CORRELATION_ID_RE`) still used `/^[A-Za-z0-9._-]{1,64}$/` — **fixed in `74e68fa`** to `/^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/`.
- **Verified Behavior Across All Layers:** `1-char` (`"a"`), leading punctuation (`".bad"`, `"-bad"`, `"_bad"`, `":bad"`), empty/whitespace, overlong (`>=65`), Unicode, CRLF/control chars, and path-like values are safely replaced with UUID4 hex (logging/middleware, zero echo) or rejected (`ValidationError` / `undefined` in `api.ts`); valid `2–64` char IDs including `:` (`"trace:d127-ok"`) propagate verbatim.
- **Formal Disposition:** **`RESOLVED`** *(verified by `test_day127_correlation_id_contract.py`, `test_sec_124_05_frontend_backend_correlation_id_regex_parity_static`, `day127-130-central-integration-parity.test.ts`, and 99/99 existing Jest suites).*

---

## 10. Idempotency ADR Assessment (`ADR-P5-IDEM-002`)

- **Document Reviewed:** `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md` (standalone ADR; `Decisions.md` untouched).
- **Verified Characterization (`test_day128_idempotency_concurrency.py`, all passed in `task-17967`):**
  1. Sequential replay deduplicates (`calls=1`, `deduplicated=[False, True]`).
  2. Concurrent duplicate `await`-yield race reproduced (`both_entered=True`, `calls=2`, `deduplicated=[False, False]`).
  3. Cross-tenant isolation (`(tenant_id, idempotency_key)`), bounded LRU eviction, and `LEDGER-TRUTHY-118` empty-ledger preservation verified.
  4. Retryable `UNAVAILABLE` outcome IS currently cached until LRU eviction; chained partial-failure replay caches step 0 `COMPLETED` and step 1 `UNAVAILABLE`.
- **Recommendation:** Adopt **Option A** (bounded single-process `_inflight` `asyncio.Future` coalescing with `asyncio.shield()`, cancellation cleanup, and skip caching retryable `TIMEOUT`/`UNAVAILABLE`) short-term for `--workers 1` staging. Defer **Option B1 (Redis)** and **Option B2 (PostgreSQL `015+` / `SCH-71-01`)** until explicit Project Owner authorization. **Zero persistence code, zero DDL, Migration `014` untouched.**

---

## 11. Summary-Injection Policy Reconciliation (`SUMMARY-INJ-UX-01`)

- **Verified Code Trace Across All 3 Layers:**
  - `InvestigationCreateRequestDTO.summary` (`http_contracts.py`) runs `_validate_safe_request_text()` (`422` on control/Bidi, inline/URI secrets including `0x..10x`, and 22 prohibited action directives).
  - `_build_handoff_steps()` (`endpoints/agents.py:233`) **discards request `summary`** — never forwarded to specialists, never echoed as `record.summary` (verified by `test_summary_inj_ux_01_request_summary_not_forwarded_to_specialists`).
  - Specialist output `summary` and aggregate `record.summary` undergo directive/secret checks and scrubbing; payload telemetry (`events`, `alert`, `detections`, `iocs`, `rag_bundle`) runs `assess_prompt_security()` emitting immutable `heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`.
  - Shreyash's UI renders summaries inside passive untrusted containers (`aria-label="Advisory untrusted data summary"` / `"Passive specialist summary"`) with explicit input-surface scope disclosure (`sawSummaryScopeNote: true`, `sawPassiveSummary: true` verified live in `task-18003`).
- **Consolidated Posture:** Matches Pranjal's recommended **Option 3 (Combined Policy)**. Request `summary` remains passive non-forwarded metadata; heuristic scanning is never claimed as guaranteed prompt-injection prevention. Formal Project Owner approval is requested only if adopting Option 1 (request-summary heuristic flagging).

---

## 12. Backend Contract Verification

Verified independently on host `DJ` (`task-17967`, `task-17968`, `task-18003`):
- Typed `iocs`, `events`, and `HuntQueryDTO(extra="forbid")` validated end-to-end (`38/38` `test_day127_a_*` + live UI `HuntQueryDTO` execution).
- Unknown-key rejection, tenant isolation (`404` anti-IDOR, `422` nested `tenant_id`), UTC timestamp & severity bounds, `SEC-127-URI-DEPTH-01` `0x..10x` + `%ZZ`/`%FF` blocking, `SEC-124-07` `is_safe_evidence_ref()` across all 6 backend layers + all 5 nested `handoff_security.py` surfaces, `SEC-124-05` correlation ID unification, `SEC-124-03` intentional `HTTP 200` on rejected specialist, and immutable `advisory_only=True` / `action_authorization_granted=False`.

---

## 13. Frontend Contract Verification

Verified independently on host `DJ` (`task-17976`, `task-17988`, `task-18003`):
- Matching TypeScript DTOs & validators (`iocs`, `events`, `HuntQueryDTO`, bare-string `hunt_query` rejection, `tenant_id` exclusion, `containsInlineSecret()` `0x..10x` + `%ZZ`/`%FF`, `isSafeEvidenceRef()` blocking `..`, leading `/`, `//`, `api.ts` `VALID_CORRELATION_ID_RE` aligned verbatim).
- Inert `<span>` evidence-ref rendering (`hasInertEvidenceRef: true`), passive untrusted summary containers (`sawPassiveSummary: true`), scope disclosure (`sawSummaryScopeNote: true`), live `payload.events` prompt-injection disclaimer (`sawHeuristicDisclaimer: true`), 5-state outcome banners, session/tenant reset, and `8/8` responsive/a11y populated viewports.

---

## 14. Default versus Staging Route Verification (`task-17968` & `task-18003`)

| Configuration | Gate | OpenAPI Paths | Probes |
|---|---|---:|---|
| Default `main.app` (`AGENTS_ROUTES_ENABLED=False`) | `False` | **`44`** | `6/6` protected probes (`GET/POST` Phase 5 + 2 provisional LLM) → **`HTTP 404`** |
| `APP_ENV=staging`, `AGENTS_ROUTES_ENABLED=False` | `False` | **`44`** | `6/6` `404` |
| `APP_ENV=development` / `testing`, `AGENTS_ROUTES_ENABLED=True` | `False` | **`44`** | `6/6` `404` |
| Isolated staging (`APP_ENV=staging`, `AGENTS_ROUTES_ENABLED=True`, LLM/RAG/TI `false`) | **`True`** | **`47`** | `4` Phase 5 ops mounted; verified live in `task-18003` (`GET /agents 200`, `POST /investigations 200/422/503`, `403`, `404`) |

---

## 15. Exact Test Commands and Results *(Central Host `DJ` Only)*

| Run | Command / Selection | Exit | Passed | Failed | Skipped | Deselected | Duration | Class |
|---|---|---:|---:|---:|---:|---:|---:|---|
| Compile (`task-17967`) | `python -m compileall -q backend\app backend\main.py backend\scripts backend\tests` | **`0`** | Clean | `0` | `0` | `0` | `<4s` | `STATIC` |
| Focused Days 127–130 + Central (`task-17967`) | `pytest <7 files: test_day127*, test_day128*, test_day129*> -q -rs` | **`0`** | **`164`** | `0` | **`1`** *(RAM)* | `0` | `37.78s` | `STATIC`+`MOCKED`+`FIXTURE`+`BLOCKED` |
| **All Phase 5 (`task-17967`)** | `pytest <29 files: test_day113..test_day129> -k "not live" -q -rs` | **`0`** | **`353`** | `0` | **`1`** *(RAM)* | **`8`** | `57.05s` | `STATIC`+`MOCKED`+`FIXTURE`+`BLOCKED` |
| Phase 1–2 (`task-17967`) | `pytest test_core.py test_phase1_observability_day16.py test_phase1_hardening_day17.py test_phase1_reliability_day18.py test_phase1_reliability_day19.py -q` | **`0`** | **`31`** | `0` | `0` | `0` | `21.41s` | `STATIC`+`FIXTURE` |
| Phase 3–4 (`task-17967`) | `pytest <37 files: test_day90..test_day112> -k "not live" -q -rs` | **`0`** | **`226`** | `0` | **`3`** | **`25`** | `41.64s` | `STATIC`+`MOCKED`+`FIXTURE` |
| `verify.py` (`task-17968`) | `python backend\verify.py` | **`0`** | `4/4 OK` (`pg 275.6ms`, `redis 1.58ms`, `qdrant 36.64ms`, `kafka 6.04ms`) | `0` | `0` | `0` | `<5s` | `LIVE` |
| Model preflight (`task-17968`) | `python backend\scripts\check_model_readiness.py` | **`0`** | `PARTIAL_BLOCKED` (`all-minilm` metadata only; 3 models `BLOCKED`) | `0` | `0` | `0` | `<3s` | `LIVE` *(metadata only)* |
| Gated 3.2B preflight (`task-17968`) | `python backend\scripts\check_model_readiness.py --model llama3.2:latest --require-ready` | **`2`** | `0` (`BLOCKED`: `694.2 < 3584.0 MB`) | — | — | — | `<3s` | `BLOCKED` |
| Governance audit (`task-17968`) | Inline Python audit + protected-file diff | **`0`** | All pass | `0` | `0` | `0` | `<5s` | `STATIC` |
| Initial FE run (`task-17976`) | `tsc; lint; focused Jest; npm test -- --runInBand --no-cache; build` | **`1`** | `lint=0`; **`99/99` existing Jest suites (`699/699`) passed**; new `day127-130-central-integration-parity.test.ts` failed (`ApiClient.get` static + `fetch` mock) | `1` *(new test)* | `0` | `0` | `5m20s` | `STATIC`+`MOCKED`+`FIXTURE` |
| **Fixed FE run (`task-17988`)** | `tsc; lint; parity Jest; npm run build` | **`0`** | `tsc=0`; `lint=0`; parity Jest **`3/3`**; `next build` **`19/19`** | `0` | `0` | `0` | `1m57s` | `STATIC`+`MOCKED`+`FIXTURE` |
| E2E Attempt #1–#2 (`task-17988`, `task-17997`) | `run_central_e2e_d127_130.py` | **`1`** | Harness passed `KAFKA_CONSUMER_ENABLED="false"` rejected by strict bool validator | — | — | — | `50s` | Harness config fix |
| **Central Live Staging E2E (`task-18003`)** | `run_central_e2e_d127_130.py` (`staging-phase5-live-day130-e2e.cjs`) | **`0`** | **`fetchInterceptionUsed=false`, `VERIFIED_LIVE`, `12/12` `HTTP 422` probes, UI `503` + `partial_failure` + `HuntQueryDTO` + disclaimer + passive summary + inert ref, `8/8` viewports, `0` hygiene errors** | `0` | `0` | `0` | `1m6s` | `LIVE` *(NOT live LLM)* |

*(Teardown note: `task-18003` printed `PORTS_AFTER_EXIT: 8000=False 13000=False 9222=True`; orphaned headless Edge on `:9222` was terminated cleanly immediately afterward and verified `PORT_9222_AFTER=False`. Skipped/deselected counts are NEVER counted as passed.)*

---

## 16. Test Classifications and Environment Details

- **Central Integration Host (`DJ`):** `Windows-10-10.0.26300-SP0`, Python `3.11.7` (`.venv`), `pytest 7.4.2`, Node `v25.6.0`, Edge `159.0.4402.78`, `RAM_TOTAL_MB=7,879.9`, `RAM_FREE_MB=683.9–774.3`, Ollama `0.40.26` (`llama3.2:latest`, `all-minilm:latest`, `llama3.2:1b`, `nomic-embed-text:latest` installed; **zero live LLM inference executed**), Qdrant collections preserved (`autosoc_pranjal_day60_db64d514`, `autosoc_staging_demo_v1`).
- **Developer Workstations (Reported Only — NOT Combined):**
  - *Pranjal:* `16,004.8 MB` RAM (`1,282.4–3,518.6 MB` free), Ollama `0.40.26` (`all-minilm:latest` & `llama3.2:latest` only — `ENV-89-01` missing `1b` & `768d`), Qdrant `[]`, reported live Day 116 ephemeral Qdrant `PASS` (`19.69s`) & Phase 5 `298 passed, 3 skipped`.
  - *Shreyash:* `7,484.8 MB` RAM (`999.3–1,836.2 MB` free), Edge `159.0.4402.78`, Ollama & Qdrant offline, reported Jest `99/99` (`699/699`) & live E2E `exit 0`.
- **Evidence Distinctions:** `STATIC` (compile, parity, governance, `tsc`, `eslint`, `build`), `MOCKED`/`FIXTURE` (pytest & Jest), `LIVE` (`verify.py`, read-only preflight, unintercepted Edge CDP `task-18003` — **explicitly NOT live LLM inference**), `BLOCKED` (`nomic-embed-text`, `llama3.2:1b`, `llama3.2:latest`, skipped `RAM-HOST-01` item, `8` deselected Phase 5 `live` items on central host).

---

## 17. Limitation-to-Test Traceability Matrix

| Finding / Limitation | Component | Risk | Existing Evidence | Required Regression Test | Actual Result | Classification | Disposition |
|---|---|---|---|---|---|---|---|
| **`SEC-127-URI-DEPTH-01`** | `http_contracts.py` & `agents-api.ts` | Medium–High (obfuscated secret ingress bypass) | Pranjal `task-17211` (`enc_3x` returned `200`) | `test_sec_127_uri_depth_01_blocks_all_encoding_depths_http_422_no_echo`, `test_sec_127_uri_depth_01_malformed_and_invalid_utf8_encodings_fail_closed`, updated `test_day127_b_*`, `day127-130-central-integration-parity.test.ts` | **`0x..10x`, `%ZZ`, `%FF` all `422` / `true`, zero echo** | `FIXTURE` | **`RESOLVED`** |
| **`SEC-124-05`** | `logging.py`, middleware, Phase 5, `api.ts`, `agents-api.ts` | Low–Medium (ID mismatch across HTTP/DTO/UI) | DJ `8a89d2d`; central audit found `api.ts:226` lag | `test_day127_correlation_id_contract.py`, `test_sec_124_05_frontend_backend_correlation_id_regex_parity_static`, `day127-130-central-integration-parity.test.ts` | **All backend + frontend regexes identical (`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`)** | `STATIC` + `FIXTURE` | **`RESOLVED`** |
| **`ADR-P5-IDEM-002` concurrent race** | `IdempotencyLedger` / `dispatch_task` | Medium (duplicate specialist execution under concurrency) | `Phase5_Idempotency_Concurrency_ADR.md` | `test_day128_reproduces_concurrent_duplicate_race_no_single_flight` | **`calls == 2`, `deduplicated == [False, False]` reproduced** | `MOCKED` | **`OPEN` *(ADR Option A pending approval)*** |
| **Retryable failure caching** | `communication.py:554` | Low–Medium (transient `503`/`504` cached until LRU) | `ADR-P5-IDEM-002` | `test_day128_transient_failure_is_cached_and_chained_replay_skips_step0` | **Reproduced (`unavail_calls == 1`, `u2.deduplicated == True`)** | `MOCKED` | **`OPEN` *(ADR Option A pending approval)*** |
| **`SUMMARY-INJ-UX-01`** | `endpoints/agents.py`, `multi-agent-investigations-dashboard.tsx` | Low (UX trust clarity; not forwarded today) | `Phase5_Summary_Prompt_Injection_Policy_Assessment.md` | `test_day128_summary_injection_policy_eval.py`, `test_summary_inj_ux_01_request_summary_not_forwarded_to_specialists`, `task-18003` E2E | **Non-forwarding verified; `sawSummaryScopeNote: true`, `sawPassiveSummary: true`** | `FIXTURE` + `LIVE` | **`ACCEPTED_LIMITATION` *(Option 3 aligned; PO sign-off optional for Option 1)*** |
| **Evidence-ref validation parity (`SEC-124-07`)** | `contracts.py`, `handoff_security.py`, `agents-api.ts` | Medium (traversal ref bypass) | Pranjal `3ec7cdf` + Shreyash `7b6a24d` | `test_day127_c_*` (23 cases + 5 nested surfaces), `REF_REGEX_PARITY=True`, `day127-130-central-integration-parity.test.ts`, `task-18003` UI/API probes | **All pass (`rag:../escape`, `rag:/leading`, `rag:a//b` blocked everywhere)** | `STATIC` + `FIXTURE` + `LIVE` | **`RESOLVED`** |
| **Model readiness & RAM (`RAM-HOST-01`)** | Central host `DJ` (`7.8 GB`) | Medium (blocks local `768d`/`1b`/`3.2B` tests) | `check_model_readiness.py` (`task-17968`) | `test_day129_model_readiness_preflight.py`, live `check_model_readiness.py --model llama3.2:latest --require-ready` | **Unit tests pass; live `683.9–694.2 MB < 3,584 MB` → `BLOCKED` exit `2`** | `MOCKED` + `BLOCKED` | **`BLOCKED`** *(host RAM constraint)* |
| **Live Ollama completion inference** | Ollama `:11434` (`1b`/`3.2B`) | Medium (unverified live completion metrics) | `RAM-HOST-01` & `ENV-89-01` | Gated behind `check_model_readiness.py --require-ready` | **Not executed (`inference_executed=false`)** | `BLOCKED` | **`BLOCKED`** |
| **Live Qdrant / retrieval** | Qdrant `:6333` | Low | Day 124–126 central `task-17773` + Pranjal `task-17226` (dev-reported) | `test_day116_live_ephemeral_qdrant...` & `test_day125_live_ephemeral_qdrant...` | **Not re-run in this batch (`-k "not live"`); `verify.py` `qdrant OK (36.64ms)` + 2 collections intact** | `LIVE` *(health only in this run)* | **`ACCEPTED_LIMITATION`** |
| **Live HTTP `429` & `504` browser E2E** | Frontend + staging runner | Low | Jest `MOCKED`/`FIXTURE` + pytest `MOCKED`/`CONTROLLED_LOCAL_SERVER` | Future Day 133 isolated staging E2E | **Not executed live in Edge CDP** | `MOCKED` / `FIXTURE` | **`OPEN` *(deferred to Day 133)*** |
| **Optional `payload.detections`, `technique_ids`, `tactic_ids` UI inputs** | `multi-agent-investigations-dashboard.tsx` | Low (API-only today) | `types/index.ts`, `agents-api.ts` | Validators exist; UI inputs absent | **Not exposed in form** | `STATIC` | **`OPEN` *(advisory Day 132)*** |
| **UI/backend contract mismatch** | Cross-stack DTOs | Low | `task-17968`, `task-17988`, `task-18003` | `test_day127_130_central_integration.py`, `day127-130-central-integration-parity.test.ts` | **Zero remaining mismatches after `74e68fa`** | `STATIC` + `FIXTURE` + `LIVE` | **`RESOLVED`** |
| **Weekly-plan chronology deviation** | DJ & Shreyash plans | Low (process/audit trail) | Git commit timestamps (§5) | Git ancestry & timestamp inspection | **DJ (`e3ee036` after `4798085`) & Shreyash (`7a95872` after `15605f6`) confirmed; Pranjal (`1992f9e` before `3ec7cdf`) compliant** | `STATIC` *(audit)* | **`ACCEPTED_LIMITATION`** *(honestly disclosed; no rewrite)* |

---

## 18. Security and Governance Audit (`task-17968`)

- Protected files (`ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/db/migrations/`, `backend/app/llm/`, `backend/requirements.txt`): **0 diffs vs `cbdccaa` and working tree**.
- `PROHIBITED_IMPORTS=[]`, `SPECIALIST_NET_IMPORTS=[]`, `SCHEDULER=['communication.py']`, `ACTION_PARITY=22 22 True`, `REF_REGEX_PARITY=True`, `MIGRATIONS=13` (`014` untouched, zero `015+`), `MITRE=14/64`.
- `CODE_DEFAULTS_ALL_FALSE=True` (`11/11` flags `False`); `DEFAULT_OPENAPI_PATHS=44` (`6/6` `404`); `STAGING_OPENAPI_PATHS=47` (gated strictly to `APP_ENV=staging` + `AGENTS_ROUTES_ENABLED=True`).
- `advisory_only=True` and `action_authorization_granted=False` locked; zero secrets echoed in logs, exceptions, or reports; inert `<span>` evidence-ref rendering; passive untrusted summary containers; zero new dependencies.

---

## 19. Unresolved Findings and Blockers

- **`RAM-HOST-01` / `ENV-89-01`:** Blocks live `nomic-embed-text:latest` (`768d`), `llama3.2:1b`, and `llama3.2:latest` (`3.2B`) completion benchmarking on central `7.8 GB` host (`683.9–774.3 MB` free) and model parity on Pranjal's host.
- **`ADR-P5-IDEM-002`:** Single-process concurrent duplicate race (`calls=2`) and retryable failure caching remain in baseline code pending Project Owner decision on Option A vs Option B1/B2.
- **`SCH-71-01` (Migration `014`):** Remains approval-gated and untouched.
- **Process Deviations:** DJ & Shreyash Week 20 plans were committed after implementation (honestly disclosed, zero history rewritten).
- **Deferred QA/UX:** Live browser `429 Retry-After` and `504` E2E verification; optional `payload.detections`, `technique_ids`, and `tactic_ids` UI form inputs.

---

## 20. Final Acceptance Decision

- **`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**
- Basis: Critical/medium security defects (`SEC-127-URI-DEPTH-01`, `SEC-124-05`, `SEC-124-07`) are **`RESOLVED`** and proven on the actual integrated tree; all final backend, frontend, governance, and unintercepted staging E2E runs exited **`0`**; zero protected-file or governance violations occurred; all remaining limitations are honestly documented with exact test/blocker traceability.

---

## 21. Git Commit and Remote Push Evidence

- **Target:** `integration/day127-130` → `origin/integration/day127-130` *(this report is committed immediately after `74e68fa` and pushed; exact final commit SHA and `git ls-remote` output recorded in handover reply).*
- **`develop` (`cbdccaa`), `main` (`d03c98f`), and all 3 developer branches (`d597ff0`, `f26d83e`, `c5b5876`) remain completely untouched.**

---

## 22. Advisory Recommendations for Days 131–133 *(NOT Started)*

1. **`SUMMARY-INJ-UX-01` Policy Sign-Off & Serializer Lock**
   - *Problem / Opportunity:* Formalize Option 3 vs Option 1 for request `summary`.
   - *Evidence:* `Phase5_Summary_Prompt_Injection_Policy_Assessment.md`, `test_summary_inj_ux_01_*`, `task-18003`.
   - *Rationale:* Prevents future PRs from accidentally forwarding unscanned request `summary` into LLM prompts.
   - *Dependencies:* Project Owner sign-off (Option 3 default vs Option 1 telemetry).
   - *Risks:* Heuristic false positives if benign analyst prose were ever hard-blocked.
   - *Suggested Deliverable:* Signed policy decision + static test locking `_build_handoff_steps()` non-forwarding (or optional telemetry DTO if Option 1 selected).
   - *Acceptance Criteria:* Documented PO approval + matching backend/UI tests passing.
   - *Responsible:* **Pranjal** (policy), **DJ** (serializer/lock), **Shreyash** (UI copy).

2. **Remaining Correlation ID / Edge-Case Hardening Check**
   - *Problem / Opportunity:* Verify no other Phase 1–4 modules define ad-hoc correlation ID regexes outside `app.core.logging.CANONICAL_CORRELATION_ID_RE` / `api.ts`.
   - *Evidence:* `74e68fa` caught `frontend/src/lib/api.ts:226` lagging behind `agents-api.ts:244`.
   - *Rationale:* Prevents future drift if new clients/routers are added.
   - *Dependencies:* None.
   - *Risks:* Very low (static regex audit).
   - *Suggested Deliverable:* Repo-wide static parity test asserting every correlation ID regex equals `CANONICAL_CORRELATION_ID_RE`.
   - *Acceptance Criteria:* Zero ad-hoc divergent correlation regexes across `backend/` and `frontend/`.
   - *Responsible:* **DJ** + **Shreyash**.

3. **Optional Typed `payload.detections`, `technique_ids`, and `tactic_ids` UI Coverage**
   - *Problem / Opportunity:* Validators exist in `agents-api.ts`; UI inputs are currently omitted.
   - *Evidence:* `frontend/src/types/index.ts`, `day127-130_Shreyash_implementation_report.md` §14.
   - *Rationale:* Enables analysts to exercise full `InvestigationPayloadDTO` from the staging UI.
   - *Dependencies:* Frozen `InvestigationPayloadDTO` schema.
   - *Risks:* Mobile `360x800` clutter if not kept inside collapsible `<details>`.
   - *Suggested Deliverable:* Compact collapsible UI inputs + Jest + responsive E2E.
   - *Acceptance Criteria:* `8/8` viewports overflow-free, strict validation parity, Jest green.
   - *Responsible:* **Shreyash** (UI), **DJ** (contract support), **Pranjal** (negative QA).

4. **Live `HTTP 429 Retry-After` and `HTTP 504` Browser E2E Verification**
   - *Problem / Opportunity:* `429`/`504` UI paths are covered in `MOCKED`/`FIXTURE` Jest rather than unintercepted staging Edge CDP.
   - *Evidence:* `day127-130_Shreyash_implementation_report.md` §14 & §17.4.
   - *Rationale:* Confirms real CORS-exposed `Retry-After` headers and deterministic `504` UI messaging over TCP.
   - *Dependencies:* Isolated staging runner override (`WEEK7_RATE_LIMIT_PER_MINUTE` separate from auth login limit) & controlled timeout test fixture.
   - *Risks:* Must not modify default/production rate limits.
   - *Suggested Deliverable:* Dedicated isolated staging `429`/`504` browser E2E run (`fetchInterceptionUsed=false`).
   - *Acceptance Criteria:* Real browser renders `HTTP 429` + `retry-after` and labeled `504` timeout cleanly, exit `0`.
   - *Responsible:* **Shreyash** (E2E harness), **DJ** (staging env config).

5. **Idempotency `ADR-P5-IDEM-002` Option A Implementation (Pending Approval)**
   - *Problem / Opportunity:* Concurrent duplicate race (`calls=2`) and retryable `UNAVAILABLE` caching reproduced in `test_day128`.
   - *Evidence:* `Phase5_Idempotency_Concurrency_ADR.md`, `test_day128_idempotency_concurrency.py`.
   - *Rationale:* Bounded in-flight `asyncio.Future` coalescing eliminates single-process duplicates with zero DDL or Redis outage risk.
   - *Dependencies:* Project Owner approval of Option A (or gated Option B1/B2).
   - *Risks:* Cancellation/deadlock bugs if `_inflight` cleanup misses an exception path; `--workers 1` remains mandatory.
   - *Suggested Deliverable:* Hardened `IdempotencyLedger` + updated race/cancellation/non-caching tests.
   - *Acceptance Criteria:* Concurrent duplicates execute once (`deduplicated=[False, True]`), cancelled waiters spare leaders, retryable `503`/`504` not cached.
   - *Responsible:* **DJ** (implementation), **Pranjal** (adversarial QA).

6. **URI Decoding & Evidence-Ref Edge Audit + Dedicated `>= 16 GB` Model Test Gate**
   - *Problem / Opportunity:* `SEC-127-URI-DEPTH-01` is resolved (`5` passes + fail-closed), and `RAM-HOST-01` still blocks `768d`/`1b`/`3.2B` live evaluation.
   - *Evidence:* `74e68fa`, `check_model_readiness.py` (`683.9–694.2 MB` free, exit `2`).
   - *Rationale:* Audit downstream `provider_contract.py` scrubbing for double-encoded URIs in telemetry and execute live `1b`/`3.2B` benchmarks only on a host passing `check_model_readiness.py --require-ready`.
   - *Dependencies:* Project Owner host RAM provisioning (`>= 3.5 GB` free) & `ENV-89-01` model-parity decision.
   - *Risks:* Forced `3.2B` loads risk host OOM; keep blocked until gated check exits `0`.
   - *Suggested Deliverable:* Downstream redaction verification note + live completion benchmark (or signed-off deferral).
   - *Acceptance Criteria:* Zero secret leakage in downstream telemetry; actual completion metrics captured on compliant host.
   - *Responsible:* **DJ** (preflight/host), **Pranjal** (redaction & eval), **Project Owner** (provisioning).
