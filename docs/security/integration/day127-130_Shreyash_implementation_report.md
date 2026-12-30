# AutoSOC — Phase 5 · Week 20 · Days 127–130 Implementation Report
## Shreyash — Typed Structured Payload Inputs, Evidence-Ref Parity, Summary Safety UX & Live Staging E2E

---

## 1. Executive Summary

- **Developer / Role:** Shreyash *(Next.js frontend, TypeScript DTOs, API client, multi-agent dashboard UX, accessibility, responsive behavior & browser QA)*
- **Phase / Week / Window:** Phase 5 — Multi-Agent System (`Weeks 17–22`) | **Week 20 · Days 127–130** *(Days 131+ and Phase 6 NOT started)*
- **Submission Status:** **`SUBMITTED_FOR_CENTRAL_INTEGRATION`**
- **Key Outcomes:**
  - Closed **`UX-PAYLOAD-FORM-01`** by adding optional typed inputs and fail-closed client validation for `payload.iocs`, `payload.events`, and structured `payload.hunt_query` (`HuntQueryDTO`, matching `b3a0d53` 1:1).
  - Closed frontend **`SEC-124-07`** parity by exporting `isSafeEvidenceRef()` rejecting `..`, leading `/` after `:`, and `//` (while keeping `STRICT_EVIDENCE_REF_RE` verbatim for static backend parity) and rendering validated refs strictly as inert text badges (never `<a href>`).
  - Added **`SEC-124-02`** percent-decoded credential-URI detection (`containsInlineSecret()`) matching backend `_CREDENTIAL_URI_RE`.
  - Addressed **`SUMMARY-INJ-UX-01`** honestly without inventing an unauthorized backend security policy: passive untrusted-data summary containers, explicit input-surface scope disclosure, preserved `heuristic-only` non-claim disclaimer on `injection_detected=true`, and unambiguous 5-state outcome banners including rejected specialists inside `HTTP 200` (`SEC-124-03`).
  - Proven live via **unintercepted Microsoft Edge `159.0.4402.78` CDP E2E (`fetchInterceptionUsed=false`, `DAY130_LIVE_E2E_EXIT=0`)**, including real UI-form `HTTP 503` (`ti_source_unavailable`), real UI-form `HTTP 200` `partial_failure`, real UI-form `HuntQueryDTO` + prompt-injection telemetry triggering `sawHeuristicDisclaimer: true`, **12/12 `HTTP 422` negative security probes**, `8/8` populated viewports (including expanded `<details>` form), and `0` hygiene violations.
  - Full regressions passed: `tsc` `0`, `eslint` `0`, **full uncached Jest `99/99` suites (`699/699` tests)**, default `:8000` `next build` **`19/19` static routes**, static evidence-ref regex parity `0`, `DEFAULT_OPENAPI_PATHS=44`, and empty protected-file diff.

---

## 2. Verified Baseline & Branch Details

- **Feature Branch:** `feature/shreyash/day127-130` *(pushed ONLY to `origin/feature/shreyash/day127-130`; NOT merged into `develop` or `main`)*
- **Verified Baseline Commit:** `develop` / `origin/develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` (`merge: integrate Day 124-126 into develop`, containing central report `3e596da` and reconciliation `b3a0d532f88b5228cca15b282a77b294d1c17624`)
- **Pre-existing Working-Tree Changes:** Clean (`develop` matched `origin/develop` identically at preflight).
- **Host Environment at Preflight (`LIVE`):** Physical RAM `7,484.8 MB` total (`999.3 MB` free at preflight; `1,836.2 MB` free before live E2E); Microsoft Edge `159.0.4402.78`; Ollama `INSTALLED_BUT_UNAVAILABLE` (CLI `0.40.21`, `:11434` timed out); Qdrant `:6333` timed out.
- **Dispositions Reviewed (`day124-126_central_integration_report.md`):** `SEC-124-03` (`ACCEPTED_LIMITATION` — intentional HTTP `200` envelope for domain rejections), `SEC-124-05` (`PARTIALLY_RESOLVED` — 1-char / leading-punct correlation ID edge case deferred to DJ), `SEC-124-07` (`RESOLVED` backend, leading `/` & `//` frontend parity completed here).
- **Governance Preservation:** Default `main.app` remains locked at `44` OpenAPI paths (`AGENTS_ROUTES_ENABLED=False` default), `advisory_only=True`, `action_authorization_granted=False`, `22/22` prohibited-action parity, zero SQL migrations (`014` untouched, no `015+`), zero edits to `backend/`, `ChangeLog.md`, `Decisions.md`, or `Flow.md`, zero new dependencies, zero Phase 6 or Day 131+ work.

---

## 3. Day-Wise Implementation Details

| Day | Scope Completed | Verification |
|---|---|---|
| **Day 127** | Inspected `InvestigationPayloadDTO` & `HuntQueryDTO` (`backend/app/agents/http_contracts.py`), `IOCTypeEnum` (`knowledge_contracts.py`), and `events` fields (`log_hunt_mitre.py`). Added matching TypeScript DTOs, strict client-side validation (`validateInvestigationTaskSubmission`), percent-decoded credential-URI scanning (`containsInlineSecret`), and collapsible accessible UI form inputs for `payload.iocs`, `payload.events`, and `payload.hunt_query` (cleared on tenant/session switch; omitted from JSON when empty). | Jest + live UI `503`/`200`/`partial_failure` + `HuntQueryDTO` execution |
| **Day 128** | Exported `isSafeEvidenceRef()` mirroring backend `backend/app/agents/contracts.py::is_safe_evidence_ref` 1:1 (blocking `..`, leading `/` after `:`, `//`; keeping `STRICT_EVIDENCE_REF_RE` verbatim for static parity). Added explicit validation feedback and rendered validated `evidence_refs_used` strictly as inert `<span>` badges (never `<a href>`). | Static pytest regex parity (`0`) + Jest (`13` invalid / `5` valid refs) + live UI & API `422` probes |
| **Day 129** | Implemented `SUMMARY-INJ-UX-01` passive untrusted-data rendering (`aria-label="Advisory untrusted data summary"` and `aria-label="Passive specialist summary"`) with clear input-surface scope disclosure stating summary heuristic scanning policy is pending cybersecurity review; kept `heuristic-only (cannot guarantee safety)` disclaimer on `injection_detected=true`; preserved 5-state outcome distinction including rejected specialists inside `HTTP 200` (`SEC-124-03`). | Jest 5-state outcome test + live UI `sawSummaryScopeNote: true`, `sawPassiveSummary: true`, `sawHeuristicDisclaimer: true` |
| **Day 130** | Authored comprehensive Jest suite (`day127-130-payload-evidence-summary-ux.test.tsx`) and unintercepted live staging Edge CDP suite (`staging-phase5-live-day130-e2e.cjs`). Executed `tsc`, `eslint`, focused Phase 5 Jest, full uncached Jest (`99/99`, `699/699`), live staging E2E (`exit 0`, `fetchInterceptionUsed=false`), restored default `:8000` `next build` (`19/19`), regex parity (`0`), OpenAPI check (`44`), and protected-diff check. | `task-5203`, `task-5219`, `task-5224` |

---

## 4. Files Created & Modified

- **Modified:**
  - `frontend/src/types/index.ts` (`+73`) — `HuntEventCategory`, `InvestigationIocType`, `InvestigationIocInput`, `InvestigationEventInput`, `HuntQueryInput`, `InvestigationPayloadInput`, optional `payload?` on `MultiAgentInvestigationTaskSubmission`.
  - `frontend/src/lib/agents-api.ts` (`+466 / -6`, staged with `git add -f --` because `frontend/src/lib` is matched by `.gitignore`) — bounds/allowlist constants, `containsInlineSecret()`, exported `isSafeEvidenceRef()`, strict `payload` (`iocs`, `events`, `technique_ids`, `tactic_ids`, `hunt_query`) validation rejecting bare-string `hunt_query`, unknown keys, `tenant_id` in events, bad timestamps/severity/bounds, and traversal evidence refs.
  - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx` (`+591 / -5`) — collapsible structured IOC / Event / Hunt Query form (`<details>`), session/tenant reset for all structured fields, evidence-ref helper copy + inert badge rendering, summary scope disclosure, passive untrusted data containers.
- **Created:**
  - `frontend/src/__tests__/day127-130-payload-evidence-summary-ux.test.tsx` (`+562`)
  - `frontend/scripts/staging-phase5-live-day130-e2e.cjs` (`+835`, preserving existing `day116` and `day126` E2E scripts intact)
  - `docs/security/integration/day127-130_Shreyash_implementation_report.md` (this report)

---

## 5. Commit SHAs

- **Verified Baseline (`develop` / `origin/develop`):** `cbdccaaa396600aacd3b438bdfce07eb6c41ab80`
- **Days 127–130 Code, Tests & E2E Commit:** `7b6a24d7646e729f8dbeee81683d87e473c93154` (`feat(frontend): add typed payload inputs, SEC-124-07 parity, and summary safety UX (Days 127-130)`, `5 files`, `+2517 / -10`)
- **Report Commit:** Committed immediately on top of `7b6a24d7646e729f8dbeee81683d87e473c93154` *(exact SHA reported in final handover response alongside `git ls-remote` verification)*.

---

## 6. Typed IOC & Event Form Changes (`UX-PAYLOAD-FORM-01`)

- Exposes optional collapsible **`Structured Payload Inputs (Optional: IOCs, Events, Hunt Query)`** (`<details>`), keeping mobile `360x800` compact and preserving legacy requests with zero `payload` key when empty.
- **`payload.iocs[]`:** dynamic `Add IOC` / `Remove` rows with canonical `IOCTypeEnum` `<select>` (`ip`, `domain`, `url`, `file_hash`, `cve`, `email`) and `value` input (`<= 64` rows, credential/URI/directive-checked).
- **`payload.events[]`:** dynamic `Add Event` / `Remove` rows strictly matching `log_hunt_mitre.py` (`event_id`, `event_category`, `host`, `source_ip`, `process`, `severity`, `timestamp`, `message`, `source_type`; `<= 200` rows). Client-supplied `tenant_id` is explicitly excluded from the UI and rejected by validation if injected programmatically.
- All structured fields reset on user/tenant/session switch.

---

## 7. Structured Hunt Query Integration (`HuntQueryDTO`, `SEC-124-01`)

- Mirrors all 9 backend fields of `HuntQueryDTO(extra="forbid")` verbatim: `max_events` (`1..200`), `min_severity` (`1..5`), `event_categories` (`7` allowlisted checkboxes), `host` (`<= 128`), `source_ip` (`<= 64`), `process` (`<= 128`), `mitre_technique_ids` (`<= 16`, `TXXXX[.XXX]`), `start_time`, and `end_time` (ISO-8601 UTC with timezone, `end_time >= start_time`).
- Bare string `hunt_query` fails closed client-side (`"Structured hunt query must be an object matching HuntQueryDTO (bare strings are not supported)."`), matching backend `HTTP 422`.

---

## 8. Evidence-Reference Validation Parity (`SEC-124-07`)

- `STRICT_EVIDENCE_REF_RE` remains **100% verbatim** (`test_frontend_backend_evidence_ref_regex_parity_static PASSED`).
- Exported `isSafeEvidenceRef()` matches backend `contracts.py::is_safe_evidence_ref`: rejects `..`, leading `/` immediately after `:`, and `//`. The verbatim regex already blocks `%`, `\`, whitespace, control chars, unknown schemes, and malformed values.
- Validated `evidence_refs_used` render strictly as inert `<span>` badges (never `<a href>`). Rejected references never render in the DOM and produce clear client-side validation feedback.

---

## 9. Summary Safety & Response UX (`SUMMARY-INJ-UX-01`)

- Does **not** invent an independent backend security policy.
- Displays explicit input-surface scope copy beneath the summary `<textarea>` noting free-text summaries are validated for control chars, credentials, and prohibited action directives, while heuristic prompt-injection scanning applies to structured payload telemetry fields (policy pending cybersecurity review).
- Renders investigation and specialist summaries inside clearly demarcated passive untrusted-data containers (`aria-label="Advisory untrusted data summary"` / `aria-label="Passive specialist summary"`), visually distinct from alerts, system notices, or authorization banners.
- Retains explicit `"heuristic-only (cannot guarantee safety)"` non-claim disclaimer whenever `untrusted_input_flags.injection_detected === true` (now proven live via `payload.events`!).

---

## 10. Specialist Rejection Handling (`SEC-124-03`)

- HTTP `200` envelopes are never automatically labeled successful: `Submission Response:` and active investigation banners distinctly separate:
  1. **Request Accepted (Async Pending/Running)** (`accepted_async=true` / `pending` / `running`)
  2. **Specialist Execution Completed (Advisory Only)** (`completed` with findings; `empty_result` when zero findings)
  3. **Partially Completed Investigation** (`partial_failure`, listing completed vs unavailable/failed/missing counts)
  4. **Specialist Execution Rejected / Failed** (`failed`, `rejected`, `unsupported_task`, `error` — even inside `HTTP 200`!)
  5. **Unavailable / Blocked Execution** (`unavailable`, `timeout`, `403`, `404` unmounted/not-found, `422`, `429 Retry-After`, `503`, `504`)

---

## 11. TypeScript, ESLint, Unit Test & Build Results

*(Shreyash workstation: Windows `win32`, Node/npm workspace, RAM `7,484.8 MB` total.)*

| Check | Class | Exact Command | Exit | Passed / Failed / Skipped / Deselected | Duration |
|---|---|---|---:|---|---:|
| Initial `tsc` + `eslint` + 9 focused suites (`task-5196`) | `STATIC` / `MOCKED` / `FIXTURE` | `npx tsc --noEmit; npm run lint; npx jest --runInBand <9 suites>` | **`1`** | `tsc=0`; `eslint=1` (`react/jsx-no-comment-textnodes` on `//`); Jest `8/9` suites (`33 passed, 2 failed`) | `2m4s` (`47.108 s` Jest) |
| Post-fix `tsc` + `eslint` + `day127-130` (`task-5203`) | `STATIC` / `MOCKED` / `FIXTURE` | `npx tsc --noEmit; npm run lint; npx jest --runInBand src/__tests__/day127-130-payload-evidence-summary-ux.test.tsx` | **`1`** | `tsc=0`; `eslint=0`; `day127-130` `3 passed, 1 failed` (test needed explicit `Threat Hunting Specialist` selection) | `1m3s` (`16.56 s` Jest) |
| **Full uncached Jest (`task-5224`)** | `MOCKED` / `FIXTURE` | `npm test -- --runInBand --no-cache` | **`0`** | **`99/99` suites passed, `699/699` tests passed, `0` failed, `0` snapshots** (`day127-130`: `14.504 s`, `day116`: `12.67 s`) | `212.369 s` (`216.0 s` wall) |
| **Default `:8000` production build (`task-5224`)** | `STATIC` | `Remove-Item Env:NEXT_PUBLIC_API_BASE_URL; npm run build` | **`0`** | **`19/19` static routes** (`Next.js 16.4.6` Turbopack; compile `2.3s`, TS `5.0s`, SSG `1012ms`) | `13.2 s` |
| **Evidence-ref regex parity (`task-5224`)** | `STATIC` | `backend/.venv/Scripts/python.exe -m pytest tests/test_day113_117_central_integration.py -k test_frontend_backend_evidence_ref_regex_parity_static -v` | **`0`** | `1 passed, 0 failed, 0 skipped, 8 deselected` | `6.50 s` |
| **Default OpenAPI & protected diff (`task-5224`)** | `STATIC` | `import main; len(main.app.openapi()['paths'])`; `git diff --name-only develop -- ChangeLog.md Decisions.md Flow.md backend/` | **`0`** | **`DEFAULT_OPENAPI_PATHS=44`**; `PROTECTED_DIFF=` empty | `<1 s` |

---

## 12. Browser E2E Results & Interception Status

- **Harness:** `run_day130_live_staging_e2e.py` → `main.create_app()` (`127.0.0.1:18000`, `APP_ENV=staging`, `AGENTS_ROUTES_ENABLED=true`, `LLM_ENABLED=false`, `LLM_PROVISIONAL_ROUTES_ENABLED=false`, `KNOWLEDGE_RAG_ENABLED=false`, `TI_ENABLED=false`, `WEEK7_RATE_LIMIT_ENABLED=true`, `KAFKA_CONSUMER_ENABLED=False`, `OPENAPI_PATHS=47`) + `next start` (`127.0.0.1:13000`) + headless **Microsoft Edge `159.0.4402.78`** CDP (`9222`) running `frontend/scripts/staging-phase5-live-day130-e2e.cjs`.
- **Interception Status:** **`fetchInterceptionUsed=false`** (zero `Fetch.enable` / zero browser API mocking).
- **Live LLM Claim:** **`liveLlmInferenceClaimed=false`** (all LLM/RAG/TI flags remained `false`).
- **Teardown:** Clean process-tree stop & log-handle close after `proc.wait(timeout=10)`; **zero teardown errors**.
- **Run Progression:**
  - Run #1 (`task-5209`, `60.2 s`, exit **`1`**): fresh staging build `STG_D130_BUILD_EXIT=0`, Steps 1–4 passed live; Step 5 halted `503` because `threat_intel` stayed first in `selectedAgents` (chain halted on Step 1 `unavailable`).
  - Run #2 (`task-5214`, `30.4 s`, exit **`1`**, `SKIP_STG_BUILD=1`): Steps 1–5 passed live (`partial_failure` in `0.49 s`); Step 6 selector mismatch on `Remove` button text vs `aria-label`.
  - **Run #3 (`task-5219`, `34.4 s`, exit `0`, `SKIP_STG_BUILD=1`, `RAM_FREE_MB=1,836.2`):** **`DAY130_LIVE_E2E_EXIT=0`**, **`liveBackendInvestigationExecution: "VERIFIED_LIVE"`**:
    - `GET /api/v1/agents` → **`200`** (6 specialists)
    - `sawSummaryScopeNote: true`
    - Client `SEC-124-07` UI blocks: `rag:../escape: true`, `rag:/leading: true`, `rag:a//b: true`
    - **UI structured IOC → real `HTTP 503`** (`sawUi503Banner: true`)
    - **UI structured IOC chain (`triage -> threat_intel -> mitre_context`) → real `HTTP 200` `partial_failure`** (`sawPartialBanner: true`, `sawUnavailableCard: true`)
    - **UI structured `events` + `HuntQueryDTO` + prompt-injection telemetry → real `HTTP 200`** (`inv-fc77fc03591a4d4c`, `sawHeuristicDisclaimer: true`, `sawPassiveSummary: true`, `hasInertEvidenceRef: true`)
    - **12/12 live staging API negative probes → `HTTP 422`** (`credUriRaw`, `credUriEncoded`, `bareStringHuntQuery`, `refDotDot`, `refLeadingSlash`, `refDoubleSlash`, `dirContainHost`, `dirIsolateEndpoint`, `dirDeleteFile`, `dirModifyFirewall`, `dirExecuteSoarPlaybook`, `dirSoarPlaybook`)
    - Logout stripped entity params (`postLogoutNext: "/investigations"`), Tenant Beta empty (`hasStaleAlpha: false`, `localStorage=0`, `sessionStorage=0`, `document.cookie=0`), cross-tenant detail probe **`404`**, `viewer_alpha` `read_only` banner visible, unassigned `admin_notenant` **`403`** (`saw403: true`)
    - **`8/8` populated viewports** (`360x800`, `768x1024`, `1024x768`, `1366x768` × `/agents` & expanded `/investigations`): `0` overflow, `main` landmark, `h1=1`, skip link, `0` unlabeled buttons/inputs
    - Hygiene: `Ollama :11434 = 0`, `Qdrant :6333 = 0`, `spoofedHeaderCount = 0`, `consoleErrorCount = 0`, `pageErrorCount = 0`

---

## 13. Test Classifications & Environment Details

- **`STATIC`:** `tsc`, `eslint`, `next build` (`19/19`), `test_frontend_backend_evidence_ref_regex_parity_static`, `DEFAULT_OPENAPI_PATHS=44`, protected-file diff.
- **`MOCKED` / `FIXTURE`:** Full uncached Jest (`99/99` suites, `699/699` tests), including `day127-130`, `day124-126`, `day120-122`, and all legacy Phase 1–5 suites.
- **`LIVE`:** `run_day130_live_staging_e2e.py` + `staging-phase5-live-day130-e2e.cjs` (`fetchInterceptionUsed=false`, `liveBackendInvestigationExecution: "VERIFIED_LIVE"`, `liveLlmInferenceClaimed: false`).
- **`BLOCKED` (Host Environment):** Live local Ollama completion/embedding & Qdrant retrieval tests remain `BLOCKED` on Shreyash's workstation (`RAM-HOST-01`: `999.3–1,836.2 MB` free / `7,484.8 MB` total RAM; Ollama `:11434` and Qdrant `:6333` offline).

---

## 14. Limitations & Unresolved Issues

1. **Summary Heuristic Policy (`SUMMARY-INJ-UX-01`):** Free-text `body.summary` is still NOT emitted in `untrusted_input_flags` by the backend; Shreyash surfaces honest input-surface scope disclosure pending Pranjal's policy & DJ's serializer decision.
2. **Correlation ID 1-Char Edge Case (`SEC-124-05`):** Shared `logging.py` regex still accepts 1-char/leading-punctuation IDs that `AgentTaskEnvelope._ASCII_ID_RE` rejects; owned by DJ.
3. **Optional `payload.detections` & `payload.alert`:** Deliberately not exposed in the form yet (only `iocs`, `events`, and `hunt_query` were requested and matched cleanly against specialist input contracts).
4. **Live `504` & `429 Retry-After`:** Verified in Jest (`MOCKED / FIXTURE`), not forced via live loopback fault injection.
5. **Pre-existing Build Warning:** Next.js multi-lockfile `turbopack.root` warning (`AutoSOC/package-lock.json` and `frontend/package-lock.json`); untouched.
6. **Non-Blocking Run Note:** `day127-130` uses `20_000` ms timeout on multi-field `userEvent` flows to avoid low-RAM flake.

---

## 15. Git Push Status

- Committed code & tests at `7b6a24d7646e729f8dbeee81683d87e473c93154` on `feature/shreyash/day127-130`.
- Report committed immediately on top and pushed to `origin/feature/shreyash/day127-130` (`develop`, `main`, and teammate branches untouched; zero force-push, reset, or merge). Exact post-push remote SHA output recorded in the final handover message.

---

## 16. Next-Batch Recommendations (Advisory Only — Days 131–133, NOT Started)

1. **Resolve `SUMMARY-INJ-UX-01` Backend Policy & Serializer Contract**
   - *Problem / Opportunity:* `body.summary` currently lacks `untrusted_input_flags` heuristic telemetry.
   - *Repository Evidence:* `task-17799` (Day 126) & `day127-130` live UI scope disclosure.
   - *Technical Rationale:* Aligning backend scanning and UI disclaimer eliminates any gap between operator expectation and specialist input channels.
   - *Dependencies:* Pranjal summary-field security policy decision; DJ HTTP serializer update if exposed.
   - *Risks:* False-positive noise on legitimate analyst prose if heuristics over-trigger.
   - *Suggested Deliverable:* Approved summary-scanning policy note + backend serializer update (if adopted) + matching frontend warning copy update.
   - *Acceptance Criteria:* Documented policy signed off by Pranjal; UI matches actual backend flag semantics 1:1 with unit + live E2E proof.
   - *Responsible Developer:* **Pranjal** (policy), **DJ** (serializer), **Shreyash** (UI alignment).

2. **Close `SEC-124-05` Correlation-ID Normalization Edge Case**
   - *Problem / Opportunity:* 1-char or leading-punctuation `X-Correlation-ID` values pass `logging.py` regex yet fail `AgentTaskEnvelope._ASCII_ID_RE`.
   - *Repository Evidence:* `day124-126_central_integration_report.md` §8 (`SEC-124-05`, `PARTIALLY_RESOLVED`).
   - *Technical Rationale:* Single shared ASCII ID grammar prevents unexpected `500`/`422` failures from unusual client headers.
   - *Dependencies:* DJ review of Phase 1–4 `logging.py` blast radius vs Phase 5 `_resolve_correlation_id`.
   - *Risks:* Cross-phase regression if global logging middleware changes without full Phase 1–4 tests.
   - *Suggested Deliverable:* Unified normalization helper + regression tests for 1-char/leading-punct headers.
   - *Acceptance Criteria:* 1-char/leading-punct header either safely replaced or accepted consistently across middleware, backend envelope, and frontend `extractSafeCorrelationId()`.
   - *Responsible Developer:* **DJ** (primary), **Shreyash** (frontend edge-case test).

3. **Optional Typed `payload.detections` / `payload.technique_ids` & Persistence ADR Readiness**
   - *Problem / Opportunity:* Analysts currently enter `iocs`, `events`, and `hunt_query`, while `InvestigationPayloadDTO.detections`/`technique_ids`/`tactic_ids` remain API-only and staging uses single-process `--workers 1` in-memory storage.
   - *Repository Evidence:* `frontend/src/types/index.ts`, `day124-126_central_integration_report.md` §16 (`PERSIST-P5-01`).
   - *Technical Rationale:* Completes remaining `InvestigationPayloadDTO` coverage and prepares UI reload/outage UX if PO selects Option B (Redis) in `ADR-P5-PERSIST-001`.
   - *Dependencies:* DJ DTO stability & explicit Project Owner persistence ADR selection (no DDL without approval).
   - *Risks:* Form clutter on `360x800` if added outside collapsible sections.
   - *Suggested Deliverable:* Compact collapsible `technique_ids`/`tactic_ids` inputs + Redis reload/outage UX verification if PO approves Option B.
   - *Acceptance Criteria:* Zero mobile overflow, `tsc`/`lint`/Jest/build green, unintercepted staging E2E green.
   - *Responsible Developer:* **DJ** (persistence ADR / Redis impl if approved), **Shreyash** (UI inputs & E2E).

4. **Live `429 Retry-After` & `504` Browser Verification on Staging**
   - *Problem / Opportunity:* `HTTP 429` and `HTTP 504` UI paths are covered in Jest (`MOCKED / FIXTURE`) rather than live loopback staging E2E.
   - *Repository Evidence:* §14 Limitations (`day127-130_Shreyash_implementation_report.md`).
   - *Technical Rationale:* Confirms real CORS-exposed `Retry-After` headers and deterministic `504` UI messaging over real TCP.
   - *Dependencies:* Isolated staging runner flag or low-threshold rate-limit override process env.
   - *Risks:* Running against default config takes too long or hits unintended auth lockouts.
   - *Suggested Deliverable:* Dedicated isolated staging `429`/`504` E2E verification run.
   - *Acceptance Criteria:* Real browser displays `Rate Limit Exceeded (HTTP 429)` + `retry-after: <n>s` and `Agent Execution Timed Out (HTTP 504)` with `fetchInterceptionUsed=false`.
   - *Responsible Developer:* **Shreyash** (E2E harness), **DJ** (staging runner env guidance).

---

## 17. Week 20 Daily Plan Reconciliation & Timing Deviation

- **Weekly Plan Path:** `docs/security/integration/Week20_Shreyash_Daily_Plan.md` *(4+3 cadence: Days 127–130 implementation + Days 131–133 advisory only)*
- **Weekly Plan Commit SHA:** `7a958729dffee9bae95a0c6a544a1464d0028ee7` *(separate commit preserving chronological history; original plan file NOT altered post-commit)*
- **Timing Deviation (Honest Disclosure):** The mandatory Week 20 daily plan prerequisite arrived **after** Days 127–130 implementation (`7b6a24d7646e729f8dbeee81683d87e473c93154`) and report (`15605f6aaf7df3e9901a040bd496347ac285c104`) had already been committed and pushed on `feature/shreyash/day127-130`. No Git rebase, amend, reset, history rewrite, or force-push was performed; the plan commit sits explicitly after `15605f6` as a transparent audit trail.

### 17.1 Planned Tasks Completed (Days 127–130)
- **Day 127:** Typed DTOs (`HuntEventCategory`, `InvestigationIocType`, `InvestigationIocInput`, `InvestigationEventInput`, `HuntQueryInput`, `InvestigationPayloadInput`), strict validator parity (`iocs`, `events`, `technique_ids`, `tactic_ids`, all 9 `HuntQueryDTO` fields, bare-string `hunt_query` rejection, event `tenant_id` rejection), percent-decoded credential-URI check (`containsInlineSecret()`), collapsible `<details>` form UI, and tenant/session reset (`7b6a24d`).
- **Day 128:** Exported `isSafeEvidenceRef()` blocking `..`, leading `/` after `:`, and `//` while keeping `STRICT_EVIDENCE_REF_RE` verbatim (static pytest parity `0`), explicit helper copy, and inert `<span>` rendering of validated `evidence_refs_used` (`7b6a24d`).
- **Day 129:** Passive untrusted-data summary containers (`aria-label="Advisory untrusted data summary"` / `aria-label="Passive specialist summary"`), honest input-surface scope disclosure pending cybersecurity review, preserved `heuristic-only (cannot guarantee safety)` disclaimer on `injection_detected=true`, and 5-state outcome banner distinction incl. rejected `HTTP 200` (`SEC-124-03`, `7b6a24d`).
- **Day 130:** Comprehensive Jest suite (`day127-130-payload-evidence-summary-ux.test.tsx`), unintercepted live staging Edge CDP suite (`staging-phase5-live-day130-e2e.cjs`, `fetchInterceptionUsed=false`, `DAY130_LIVE_E2E_EXIT=0`, `12/12` `HTTP 422` negative probes, `8/8` populated viewports), full uncached Jest (`99/99` suites, `699/699` tests), default `:8000` `next build` (`19/19` static routes), regex parity (`0`), `DEFAULT_OPENAPI_PATHS=44`, and protected-diff empty (`task-5219`, `task-5224`).

### 17.2 Planned Tasks Deferred (Out of Completed Days 127–130 Code Scope)
- **`payload.technique_ids` / `payload.tactic_ids` UI inputs:** Validators exist in `agents-api.ts`; form UI inputs deferred to advisory Day 132 to avoid cluttering mobile `360x800` beyond the core requested `iocs`, `events`, and `hunt_query`.
- **`payload.detections` / `payload.alert` UI inputs:** Deliberately deferred pending explicit scope requirement.
- **Backend-emitted `summary` heuristic scanning flags (`SUMMARY-INJ-UX-01`):** Deferred pending Pranjal's cybersecurity policy & DJ's serializer decision (advisory Day 131).
- **`SEC-124-05` 1-char / leading-punctuation correlation-ID parity:** Deferred to DJ (advisory Day 131).
- **Live browser `429 Retry-After` and `504` fault-injection runs:** Covered via `MOCKED / FIXTURE` Jest; live staging run deferred to advisory Day 133.
- **Local host Ollama/Qdrant RAG live tests on Shreyash workstation:** `BLOCKED` by `RAM-HOST-01` (`999.3–1,836.2 MB` free / `7,484.8 MB` total RAM) and offline `:11434` / `:6333`.

### 17.3 Deviations from Plan & Evidence-Based Reasons
1. **Plan creation timing (retroactive commit `7a95872`):** Plan instruction arrived after `7b6a24d` and `15605f6`; preserved Git history transparently rather than rewriting history.
2. **ESLint JSX literal `//` (`task-5196`):** `<code className="font-mono">//</code>` triggered `react/jsx-no-comment-textnodes`; fixed cleanly to `{"//"}`.
3. **Jest test timeouts & fixtures (`task-5196` → `task-5203` → `task-5224`):** Raised multi-field `userEvent` timeouts to `20_000` ms under low host RAM (`999.3 MB` free), added an observed event to the `completed` outcome fixture (because empty `completed` honestly classifies as `empty_result`), and explicitly selected `Threat Hunting Specialist` instead of default `Alert Triage Specialist`.
4. **Live E2E Run #1 & #2 harness corrections (`task-5209`, `task-5214` → `task-5219`):** Step 5 initially left `threat_intel` first in `selectedAgents` (correctly halting the chain on Step 1 `unavailable` with `503`); reordered checkboxes to `triage -> threat_intel -> mitre_context` (`partial_failure` in `0.49 s`). Step 6 initially matched button text instead of `aria-label="Remove IOC 1"`; updated selector cleanly.

### 17.4 Updated Recommendations for Days 131–133 *(Advisory Only — NOT Started / NOT Authorized)*
- All four Days 131–133 recommendations in §16 and Part 2 of `Week20_Shreyash_Daily_Plan.md` (`7a95872`) remain current, with no changes required after reconciliation. **Additional concrete staging-E2E note for Day 133:** reuse `run_day130_live_staging_e2e.py`'s direct `main.create_app()` pattern (no detached worktree needed now that `develop` includes `2d2a9b1`) and keep `WEEK7_AUTH_RATE_LIMIT_PER_MINUTE=10` separate from any lowered `WEEK7_RATE_LIMIT_PER_MINUTE` override used to prove live `HTTP 429 Retry-After` in Edge CDP.
