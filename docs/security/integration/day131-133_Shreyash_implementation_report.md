# AutoSOC — Phase 5 · Week 20 · Days 131–133 Implementation Report
## Shreyash — Optional Detections/MITRE Inputs, Correlation ID Parity & 429/504 Browser Verification

---

## 1. Execution Summary, Branch, Baseline & Commit SHAs

- **Developer / Role:** Shreyash *(Next.js frontend, dashboard UX, TypeScript DTOs, API client integration & browser QA)*
- **Phase / Week / Window:** Phase 5 — Multi-Agent System (`Weeks 17–22`) | **Week 20 · Days 131–133** *(Week 21+ and Phase 6 NOT started)*
- **Status:** **`SUBMITTED_FOR_CENTRAL_INTEGRATION`** *(Central integration acceptance is NOT claimed.)*
- **Feature Branch:** `feature/shreyash/day131-133` *(pushed ONLY to `origin/feature/shreyash/day131-133`; NOT merged into `develop` or `main`)*
- **Verified Starting Baseline:** `develop` / `origin/develop @ 774aece3d874cc7bd4d5598b4922999f67ac3e2e` (`merge: integrate Day 127-130 into develop`, containing central report `81990f1`, reconciliation `74e68fa`, and relocation `eb7185b`)
- **Read-Only Peer Ref Inspected:** `origin/feature/dj/day131-133 @ 998dccf26f60b938065adc04ec90a94c7fac0238` (`run_staging_429_504_probe.py`, `test_day131_correlation_id_repo_parity.py`, `day131-133_DJ_implementation_report.md`) — untouched.
- **Preserved Stashes:** `stash@{0}`, `stash@{1}` untouched.
- **Code, Tests & E2E Commit SHA:** `2357e1f5305922aaf06393c04e9af3d0349ad140` (`feat(frontend): add detections/MITRE inputs, align error-classification correlation regex, and verify 429/504 E2E (Days 131-133)`, `6 files`, `+1235 / -2`)
- **Report Commit SHA:** Committed immediately on top of `2357e1f5305922aaf06393c04e9af3d0349ad140` *(exact final SHA & `git ls-remote` output recorded in handover message).*

---

## 2. Mandatory Week 20 Plan Verification

- **Authoritative Plan Path:** `docs/security/weekly-plans/Week20_Shreyash_Daily_Plan.md`
- **Presence & Integrity:** Present and **byte-for-byte untouched** (`PROTECTED_DIFF=` empty against `develop`). Not relocated, renamed, recreated, or rewritten.
- **Verified Plan Commit SHAs (`git log --follow`):**
  - Relocation commit (byte-for-byte move to `weekly-plans/`): **`eb7185b467d7d8e42058f378c5b5751f2d967a6d`**
  - Original plan commit: **`7a958729dffee9bae95a0c6a544a1464d0028ee7`**

---

## 3. Day-Wise Implementation Details

- **Day 131:** Verified `develop @ 774aece`, preserved stashes, read `Week20_Shreyash_Daily_Plan.md`, inspected `origin/feature/dj/day131-133` read-only (`run_staging_429_504_probe.py`, `test_day131_correlation_id_repo_parity.py`), audited all frontend ID regexes across `frontend/src/` (catching the sole remaining divergence in `frontend/src/hooks/error-classification.ts:18`), inspected `log_hunt_mitre.py` `detections` fields, and confirmed Redis `:6379` & Docker daemon offline on Shreyash's workstation (`REDIS_6379_OPEN=False`).
- **Day 132:** Added optional typed `payload.detections` DTO/validator/UI rows plus compact `payload.technique_ids` and `payload.tactic_ids` inputs inside the existing collapsible `<details>` block; aligned `frontend/src/hooks/error-classification.ts:18` `VALID_CORRELATION_ID_RE` to canonical `^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`; authored [day131-133-detections-correlation-and-regression.test.tsx](../../../frontend/src/__tests__/day131-133-detections-correlation-and-regression.test.tsx) (static repo-wide frontend regex parity, runtime ID edge cases, detection/MITRE validation, `429`/`504`/`500` classification, UI submit + tenant-switch reset); authored unintercepted `CONTROLLED_LOCAL_SERVER` E2E script [staging-phase5-day133-429-504-e2e.cjs](../../../frontend/scripts/staging-phase5-day133-429-504-e2e.cjs).
- **Day 133:** Ran `tsc`, `eslint`, focused Phase 5 Jest (`11/11`, `43/43`), unintercepted `CONTROLLED_LOCAL_SERVER` Edge CDP E2E (`exit 0`, `fetchInterceptionUsed=false`, `8/8` populated viewports), full uncached Jest (`101/101`, `707/707`), restored default `:8000` `next build` (`19/19`), both backend static parity checks (`SEC-124-05` & `evidence_ref`), default OpenAPI `44` paths + `6/6` `404` probes, protected-file diff check, and wrote this report.

---

## 4. Files Changed & Reasons

- **Modified:**
  - `frontend/src/types/index.ts` (`+14`) — added `InvestigationDetectionInput` matching `log_hunt_mitre.py` and optional `detections?` on `InvestigationPayloadInput`.
  - `frontend/src/lib/agents-api.ts` (`+110`, staged with `git add -f --` because `frontend/src/lib` is matched by `.gitignore`) — added `MAX_INVESTIGATION_DETECTIONS = 100`, added `"detections"` to `ALLOWED_PAYLOAD_OBJECT_KEYS`, and implemented strict `payload.detections` validation (rejects `tenant_id`, unknown keys, invalid MITRE format, control chars/secrets/credential URIs/prohibited directives, `> 100` entries).
  - `frontend/src/hooks/error-classification.ts` (`+2 / -1`) — aligned `VALID_CORRELATION_ID_RE` from `/^[A-Za-z0-9._-]{1,64}$/` to canonical `/^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/` (`SEC-124-05`).
  - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx` (`+226 / -1`) — added collapsible `payload.detections` rows and compact `payload.technique_ids` / `payload.tactic_ids` inputs, omitted from outbound JSON when empty, cleared cleanly on tenant/session switch.
- **Created:**
  - `frontend/src/__tests__/day131-133-detections-correlation-and-regression.test.tsx` (`+381`)
  - `frontend/scripts/staging-phase5-day133-429-504-e2e.cjs` (`+503`)
  - `docs/security/integration/day131-133_Shreyash_implementation_report.md` (this report)

---

## 5. Optional Typed Payload Inputs & DTO Parity

- Reused frozen `InvestigationPayloadDTO(extra="forbid")` (`detections <= 100`, `technique_ids <= 32`, `tactic_ids <= 14`) and existing `agents-api.ts` validators without inventing or broadening backend schemas.
- `InvestigationDetectionInput` matches `backend/app/agents/specialists/log_hunt_mitre.py` verbatim: `detection_id`, `rule_id`, `status`, `summary`, `mitre_techniques`, `evidence_event_ids`.
- Zero `tenant_id` or server-controlled fields exposed in the UI; programmatic `tenant_id` injection inside `detections` or `events` fails closed client-side.
- Empty optional inputs are omitted entirely from serialized requests, preserving backwards compatibility with existing `iocs`, `events`, and `HuntQueryDTO` workflows.
- All structured fields clear on tenant/user/session switch (`day131-133` UI test + `day127-130` UI test).

---

## 6. Correlation ID Parity Findings

- **Audit Discovery:** Scanning all non-test `.ts`/`.tsx` files under `frontend/src/` confirmed:
  - `frontend/src/lib/api.ts:227` (`VALID_CORRELATION_ID_RE`): canonical `^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`
  - `frontend/src/lib/agents-api.ts:244` (`STRICT_ASCII_ID_RE`): canonical `^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`
  - **`frontend/src/hooks/error-classification.ts:18` (`VALID_CORRELATION_ID_RE`): PREVIOUSLY DIVERGENT (`^[A-Za-z0-9._-]{1,64}$`) — FIXED in `2357e1f` to match canonical `^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`.**
- **Central Integration Merge Note:** Once `feature/shreyash/day131-133` merges alongside DJ's `origin/feature/dj/day131-133`, central integration should remove `"frontend/src/hooks/error-classification.ts"` from `_KNOWN_DIVERGENT_DEFINITIONS` in `backend/tests/test_day131_correlation_id_repo_parity.py`.
- **Runtime Coverage Verified:** Valid IDs (`"ab"`, `"trace:d131-ok"`, `"req_123.abc:01"`, 64-char) accepted verbatim; invalid IDs (`"a"`, `".leading"`, `"-leading"`, `"_leading"`, `":leading"`, 65-char, Unicode, CRLF, whitespace, `/`) rejected cleanly with `undefined` (zero unsafe echo).

---

## 7. Summary & Evidence-Reference UX Verification

- Combined **Option 3** summary policy preserved intact: request `summary` remains excluded from specialist handoff, summaries render strictly inside passive advisory untrusted-data containers with explicit input-surface scope disclosure, and heuristic warnings keep non-claim wording (`heuristic-only (cannot guarantee safety)`).
- `isSafeEvidenceRef()` remains aligned with backend (`..`, leading `/` after `:`, `//` rejected; verbatim `STRICT_EVIDENCE_REF_RE` locked by pytest parity). Validated refs render strictly as inert `<span>` badges (never `<a href>`).
- Existing `iocs`, `events`, `HuntQueryDTO`, unknown-key rejection, UTC timestamp/severity bounds, tenant isolation, 5-state execution banners, and partial-failure displays verified via full Jest regression (`101/101`, `707/707`).

---

## 8. HTTP `429` & `504` Browser E2E Evidence

- **Interception Status:** **`fetchInterceptionUsed=false`** (zero `Fetch.enable` / zero browser API mocking).
- **Host Redis Prerequisite Check (`LIVE`):** `Test-NetConnection 127.0.0.1:6379` → **`REDIS_6379_OPEN=False`**; Docker Desktop daemon is NOT running (`open //./pipe/dockerDesktopLinuxEngine`). Because `backend/app/core/rate_limit.py` fails open cleanly without Redis, **Redis-backed `LIVE` `HTTP 429` is honestly classified `BLOCKED` on Shreyash's workstation** *(note: DJ independently verified `LIVE` Redis-backed `HTTP 429` via `httpx` on DJ's host in `998dccf`).*
- **`CONTROLLED_LOCAL_SERVER` Unintercepted Edge CDP E2E (`task-5332`, Edge `159.0.4402.78`, `RAM_FREE_MB=1,468.3`):**
  - Harness: `run_day133_controlled_429_504_e2e.py` (real loopback TCP FastAPI app on `:18000` mounting `build_unmounted_phase5_agents_router()` + outermost `CORSMiddleware` exposing `X-Request-ID, X-Correlation-ID, Retry-After` + Next.js `:13000` + headless Edge CDP `:9222`).
  - **Result:** **`DAY133_CTRL_E2E_EXIT=0`** (`20.7 s`):
    - Real TCP `payload.detections` + `technique_ids` + `tactic_ids` submit → **`HTTP 200`**, `sawDetSubmission: true`
    - Controlled real TCP **`HTTP 429`** (`Retry-After: 37`, `X-Correlation-ID: trace:d133-429-ok`) → `saw429Title: true`, `hasWaitHint: true`, `hasRetryAfterMeta: true`, `hasCorrelation: true`
    - Controlled real TCP **`HTTP 504`** (`X-Correlation-ID: trace:d133-504-ok`) → `saw504Title: true`, `hasCorrelation: true`, `notLabeledRateLimit: true`
    - Controlled real TCP **`HTTP 500`** (`X-Correlation-ID: trace:d133-500-ok`) → `hasHttp500Badge: true`, `notLabeled429: true`, `notLabeled504: true`, `hasCorrelation: true`
    - `storageAudit`: `localStorageLen=0`, `sessionStorageLen=0`, `documentCookieLen=0`
    - `hygiene`: `Ollama :11434 = 0`, `Qdrant :6333 = 0`, `spoofedHeaderCount = 0`, `consoleErrorCount = 0`, `pageErrorCount = 0`
  - **Earlier Run Attempts (Transparent Audit):** `task-5314` (`76.8s`, exit `1`: `create_signed_jwt` kwarg mismatch; build passed), `task-5322` (`47.8s`, exit `1`: `AuthenticatedPrincipal(email=...)` kwarg), `task-5327` (`31.2s`, exit `1`: `CORSMiddleware` registered inside `@app.middleware("http")` caused `net::ERR_FAILED` on `429` — fixed by moving `CORSMiddleware` outermost).

---

## 9. Exact Commands, Test Classifications, Exit Codes & Results

*(Host: Shreyash Windows `win32`, `RAM_TOTAL_MB=7,484.8`, `RAM_FREE_MB=685.9` preflight / `1,468.3` before E2E, Edge `159.0.4402.78`, Ollama/Qdrant/Redis/Docker offline.)*

| Check | Class | Exact Command | Exit | Result (Passed / Failed / Skipped / Deselected) | Duration |
|---|---|---|---:|---|---:|
| `tsc` + `eslint` + 11 focused suites (`task-5309`) | `STATIC` / `MOCKED` / `FIXTURE` | `npx tsc --noEmit; npm run lint; npx jest --runInBand <11 day11*/day12*/day13* suites>` | **`0`** | `tsc=0`; `eslint=0`; **`11/11` suites, `43/43` tests passed, `0` failed/skipped** (`day131-133`: `7.886 s`) | `2m6s` (`55.914 s` Jest) |
| Controlled `429`/`504`/`500` Edge CDP E2E (`task-5332`) | `CONTROLLED_LOCAL_SERVER` | `SKIP_STG_BUILD=1 python run_day133_controlled_429_504_e2e.py` | **`0`** | `fetchInterceptionUsed=false`; **`detections` `200`, `429` `Retry-After: 37`, `504`, `500`, `8/8` viewports clean**; `redisBackedLive429: BLOCKED` | `20.7 s` |
| **Full uncached Jest (`task-5337`)** | `MOCKED` / `FIXTURE` | `npm test -- --runInBand --no-cache` | **`0`** | **`101/101` suites, `707/707` tests passed, `0` failed, `0` snapshots** (`day131-133`: `10.338 s`, `day127-130`: `17.071 s`, `day116`: `15.385 s`) | `307.776 s` (`315.6 s` wall) |
| **Default `:8000` `next build` (`task-5337`)** | `STATIC` | `Remove-Item Env:NEXT_PUBLIC_API_BASE_URL; npm run build` | **`0`** | **`19/19` static routes** (`Next.js 16.4.6` Turbopack; compile `3.6s`, TS `6.0s`, SSG `930ms`) | `17.1 s` |
| Correlation-ID regex parity (`task-5337`) | `STATIC` | `pytest tests/test_day127_130_central_integration.py -k test_sec_124_05_frontend_backend_correlation_id_regex_parity_static -q` | **`0`** | `1 passed, 0 failed, 0 skipped, 19 deselected` | `9.39 s` |
| Default `44` paths + `6/6` `404` probes (`task-5337`) | `STATIC` / `FIXTURE` | Inline `TestClient(main.app)` probe script | **`0`** | **`DEFAULT_OPENAPI_PATHS=44`**, all `6/6` protected probes `HTTP 404` | `<2 s` |
| Evidence-ref regex parity (`task-5343`) | `STATIC` | `pytest tests/test_day113_117_central_integration.py -k test_frontend_backend_evidence_ref_regex_parity_static -q` | **`0`** | `1 passed, 0 failed, 0 skipped, 8 deselected` | `9.25 s` |
| Protected files & plan diff (`task-5337`, `task-5343`) | `STATIC` | `git diff --name-only develop -- ChangeLog.md Decisions.md Flow.md backend/ docs/security/weekly-plans/Week20_Shreyash_Daily_Plan.md` | **`0`** | `PROTECTED_DIFF=` empty, `git diff --cached --check` clean | `<1 s` |

---

## 10. Responsive & Accessibility Results (`task-5332`, `8/8` Viewports Clean)

| Route | Viewport | `docOverflowX` | `mainOverflowX` | Text Overflow | `main` Landmark | `h1` Count | Skip Link | Unlabeled Buttons | Unlabeled Inputs |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `/agents` | `360x800` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |
| `/agents` | `768x1024` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |
| `/agents` | `1024x768` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |
| `/agents` | `1366x768` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |
| `/investigations` *(expanded)* | `360x800` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |
| `/investigations` *(expanded)* | `768x1024` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |
| `/investigations` *(expanded)* | `1024x768` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |
| `/investigations` *(expanded)* | `1366x768` | `false` | `false` | `0` | `true` | `1` | `true` | `0` | `0` |

---

## 11. Limitations, Blockers & Deferred Items

1. **`REDIS_6379_OPEN=False` (`BLOCKED` Live Redis `429`):** Docker Desktop and Redis `:6379` are offline on Shreyash's workstation, so real Redis-backed `LIVE` `HTTP 429` browser E2E is classified **`BLOCKED`** here (covered via `CONTROLLED_LOCAL_SERVER` `task-5332` and DJ's host `httpx` probe in `998dccf`).
2. **`CONTROLLED_LOCAL_SERVER` Scope:** `task-5332` returned deterministic `429`/`504`/`500` over real TCP with `CORSMiddleware` + real `build_unmounted_phase5_agents_router()`; it does NOT exercise live Redis fixed-window accounting or real slow external I/O.
3. **`RAM-HOST-01`:** Free RAM ranged `685.9–1,468.3 MB` / `7,484.8 MB`; Ollama (`:11434`) and Qdrant (`:6333`) remain offline on this host.
4. **Pending Central Test Update:** Remove `frontend/src/hooks/error-classification.ts` from `_KNOWN_DIVERGENT_DEFINITIONS` in DJ's `test_day131_correlation_id_repo_parity.py` during central integration.
5. **Pre-existing Warning:** Next.js multi-lockfile `turbopack.root` warning (`AutoSOC/package-lock.json` and `frontend/package-lock.json`); untouched.
6. **Deferred:** `payload.alert` structured form input (not requested in Days 131–133 scope), `ADR-P5-IDEM-002` Option A/B1/B2 implementation (pending PO decision).

---

## 12. Deviations from Existing Week 20 Plan

1. **Redis-backed `LIVE` `429` vs `CONTROLLED_LOCAL_SERVER`:** `Week20_Shreyash_Daily_Plan.md` Day 133 envisioned triggering real Redis-backed `HTTP 429` via lowered `WEEK7_RATE_LIMIT_PER_MINUTE`; because Docker Desktop & Redis `:6379` are offline on Shreyash's workstation, we kept default config untouched, marked live Redis-backed `429` honestly as **`BLOCKED`**, and executed unintercepted **`CONTROLLED_LOCAL_SERVER`** Edge CDP `429`/`504`/`500` verification (`fetchInterceptionUsed=false`).
2. **Additional real defect fixed:** Fixed the divergent `VALID_CORRELATION_ID_RE` in `frontend/src/hooks/error-classification.ts:18` (identified by repo-wide scan and matching DJ's `_KNOWN_DIVERGENT_DEFINITIONS`).
3. **Standalone parity pytest invocation:** In `task-5337`, passing two `-k` flags in one pytest command ran only `test_sec_124_05_frontend_backend_correlation_id_regex_parity_static`; `test_frontend_backend_evidence_ref_regex_parity_static` was subsequently executed cleanly in `task-5343` (`REF_PARITY_EXIT=0`).

---

## 13. Advisory Recommendations for Next Batch *(Week 21 · Days 134–136 — NOT Started)*

1. **Central Merge & Live Redis-Backed `429` Browser E2E on Redis-Enabled Host**
   - *Rationale:* Closes the single host-environment gap (`REDIS_6379_OPEN=False`) by running `staging-phase5-day133-429-504-e2e.cjs` (pointed at DJ's `run_staging_429_504_probe.py --mode serve-429-staging`) on DJ's host with live Redis `:6379`.
   - *Dependencies:* Merge of `origin/feature/dj/day131-133` + `feature/shreyash/day131-133` (updating `_KNOWN_DIVERGENT_DEFINITIONS = {}`).
   - *Risks:* Auth login limit (`10/min`) must remain separate from API limit override.
   - *Deliverable & Acceptance:* Live `fetchInterceptionUsed=false` Edge CDP pass showing real Redis-backed `HTTP 429` + `Retry-After` header.
2. **Optional `IdempotencyLedger` Option A UI Verification (`ADR-P5-IDEM-002`)**
   - *Rationale:* Once Project Owner approves Option A single-flight coalescing + non-caching of retryable `503`/`504`, verify rapid duplicate UI submits and retry recovery cleanly.
   - *Dependencies:* Explicit PO sign-off & DJ backend implementation.
   - *Risks:* Single-process `--workers 1` remains mandatory.
   - *Deliverable & Acceptance:* Frontend duplicate-submit / retry Jest & staging E2E green without stale cached `503`/`504`.
3. **Phase 5 Closeout Accessibility & Keyboard Regression Audit**
   - *Rationale:* Before moving toward Phase 5 closeout, run targeted keyboard-navigation/screen-reader focus audits across all collapsible `<details>` structured payload rows (`iocs`, `events`, `detections`, `hunt_query`, `technique_ids`, `tactic_ids`).
   - *Dependencies:* None.
   - *Risks:* Low; preserves existing UI structure.
   - *Deliverable & Acceptance:* Keyboard-only focus/submit/clear pass across desktop and mobile viewports with zero regressions.
