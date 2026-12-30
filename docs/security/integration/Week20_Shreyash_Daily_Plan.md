# AutoSOC — Week 20 Daily-Wise Implementation Plan (Shreyash)
## Phase 5: Multi-Agent System | 4+3 Cadence: Days 127–130 (Implementation) + Days 131–133 (Advisory Only)

- **Developer & Role:** **Shreyash** *(Frontend Architecture, Next.js Dashboard, TypeScript DTOs, API Integration, Accessibility, Responsive Behavior & Browser QA)*
- **Phase / Week:** Phase 5 — Multi-Agent System (`Weeks 17–22`) | **Week 20 · Days 127–133**
- **Verified Common Baseline:** `develop` / `origin/develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` (`merge: integrate Day 124-126 into develop`, containing reconciliation `b3a0d532f88b5228cca15b282a77b294d1c17624` and central report `3e596da`)
- **Feature Branch:** `feature/shreyash/day127-130` *(Days 131–133 branch NOT created)*
- **Cross-Developer Ownership & Boundaries:**
  - **DJ:** Architecture, backend (`backend/app/agents/`, `backend/main.py`), orchestration, persistence ADR (`ADR-P5-PERSIST-001`), AI infrastructure & DevOps.
  - **Pranjal:** Cybersecurity pipeline, specialist agents (`backend/app/agents/specialists/`), threat intelligence, IOC, MITRE ATT&CK & adversarial testing.
  - **Shreyash:** Frontend (`frontend/src/`, `frontend/scripts/`), dashboard, UX, API integration & browser QA.
- **Evidence Sources Inspected:**
  - `docs/security/integration/day124-126_central_integration_report.md` (`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`)
  - `docs/security/integration/day124-126_Shreyash_implementation_report.md` (`f01337f`)
  - `backend/app/agents/http_contracts.py` (`HuntQueryDTO`, `InvestigationPayloadDTO`, `_CREDENTIAL_URI_RE`)
  - `backend/app/agents/contracts.py` (`is_safe_evidence_ref`, `STRICT_EVIDENCE_REF_RE`)
  - `backend/app/threat_intelligence/knowledge_contracts.py` (`IOCTypeEnum`)
  - `backend/app/agents/specialists/log_hunt_mitre.py` (`BoundedInvestigationQuery`, `events` record loader)
  - Host snapshot at preflight: `RAM_TOTAL_MB=7,484.8`, `RAM_FREE_MB=999.3`, Microsoft Edge `159.0.4402.78`, Ollama `INSTALLED_BUT_UNAVAILABLE` (CLI `0.40.21`, `:11434` timed out), Qdrant `:6333` timed out (`RAM-HOST-01`).

> **Chronological & Integrity Disclosure:** This Week 20 planning document was requested **after** Days 127–130 implementation (`7b6a24d7646e729f8dbeee81683d87e473c93154`) and report (`15605f6aaf7df3e9901a040bd496347ac285c104`) had already been committed and pushed on `feature/shreyash/day127-130`. Per governance rules, Git history was **not** rewritten, rebased, or force-pushed; this plan preserves the exact original Day 124–126 baseline analysis and Day 127–133 plan independently, and the reconciliation & timing deviation are documented separately in `docs/security/integration/day127-130_Shreyash_implementation_report.md` (§17).

> **Authorization Boundary:**
> - **Part 1 — Days 127–130 (4 days):** Authorized implementation scope.
> - **Part 2 — Days 131–133 (3 days):** **Advisory recommendations ONLY — NOT authorized and NOT started.** Do not create a Day 131–133 branch, modify code for Days 131–133, or execute future-day tasks without explicit Project Owner authorization.

---

# Part 1 — Authorized Implementation Batch (Days 127–130 · Four Days)

## Day 127 — Typed Structured Investigation Inputs (`UX-PAYLOAD-FORM-01`, `SEC-124-01`, `SEC-124-02`)

1. **Objectives:**
   Close `UX-PAYLOAD-FORM-01` by exposing optional, typed, client-validated inputs for `payload.iocs`, `payload.events`, and structured `payload.hunt_query` aligned 1:1 with backend `InvestigationPayloadDTO` and `HuntQueryDTO`, while preserving backwards compatibility with empty-payload requests and keeping backend validation authoritative.
2. **Recommended Implementation Tasks:**
   - Inspect `backend/app/agents/http_contracts.py` (`HuntQueryDTO`, `InvestigationPayloadDTO`, `_CREDENTIAL_URI_RE`), `knowledge_contracts.py` (`IOCTypeEnum`), and `log_hunt_mitre.py` (`events` field list).
   - Add matching TypeScript interfaces (`HuntEventCategory`, `InvestigationIocType`, `InvestigationIocInput`, `InvestigationEventInput`, `HuntQueryInput`, `InvestigationPayloadInput`) and optional `payload?` field on `MultiAgentInvestigationTaskSubmission`.
   - Extend `validateInvestigationTaskSubmission()` to validate `iocs` (`<= 64`), `events` (`<= 200`, rejecting client-supplied `tenant_id`), `technique_ids` (`<= 32`), `tactic_ids` (`<= 14`), and all 9 `HuntQueryDTO` fields (`max_events`, `min_severity`, `event_categories`, `host`, `source_ip`, `process`, `mitre_technique_ids`, `start_time`, `end_time` ordering); reject bare-string `hunt_query` (`SEC-124-01`) and raw/percent-encoded credential URIs (`SEC-124-02`).
   - Add collapsible accessible `<details>` inputs in `MultiAgentInvestigationsDashboard` for IOCs, events, and hunt query, omitted from JSON when empty and reset on tenant/session switch.
3. **Expected Files / Modules Affected:**
   - `frontend/src/types/index.ts`
   - `frontend/src/lib/agents-api.ts`
   - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`
4. **Dependencies on Other Developers:**
   - **DJ (`b3a0d53`):** Frozen `HuntQueryDTO` and `InvestigationPayloadDTO(extra="forbid")` field names and validation bounds.
   - **Pranjal:** Canonical `IOCTypeEnum` values and `log_hunt_mitre.py` normalized event fields (no invented fields).
5. **Security & Architectural Considerations:**
   - Never expose `tenant_id`, `requested_tenant_id`, or `action_authorization_granted` inputs in UI.
   - Preserve 22/22 prohibited-action key validation, `advisory_only=True`, `action_authorization_granted=False`, and one-way `agents-api.ts -> api.ts` import boundary.
   - Client checks are defense-in-depth only; backend remains authoritative.
   - Reject percent-encoded credential URIs (`SEC-124-02`) without echoing raw secrets in error copy.
6. **Expected Deliverables:**
   - Typed DTO interfaces, strict validators, `containsInlineSecret()` helper, collapsible accessible structured payload UI form.
7. **Acceptance Criteria:**
   - Valid `iocs`/`events`/`hunt_query` pass validation and serialize accurately; empty form omits `payload`.
   - Bare-string `hunt_query`, unknown keys, event `tenant_id`, reversed timestamps, out-of-range ints, and credential URIs fail closed.
   - Tenant/session switch clears all structured form rows and hunt query fields.
   - Zero horizontal overflow at `360x800` through `1366x768`.
8. **Testing & Verification Strategy:**
   - Unit tests for valid/invalid `payload.iocs`, `payload.events`, `HuntQueryDTO`, `SEC-124-02` URIs, legacy omission, and UI submission + tenant-switch reset.
   - Live staging UI test triggering real `HTTP 503` (`ti_source_unavailable`) and real `HTTP 200` `partial_failure` directly from the browser form.
9. **Potential Risks & Blockers:**
   - Mobile/tablet overflow if structured inputs are placed inline without a collapsible container.
   - Optional `payload.detections` and `payload.alert` are intentionally excluded unless separately specified.
   - Low host RAM (`RAM-HOST-01`) slows multi-field `userEvent` Jest tests.

---

## Day 128 — Evidence-Reference Validation Parity (`SEC-124-07`)

1. **Objectives:**
   Achieve 1:1 parity between frontend `isSafeEvidenceRef()` and backend `backend/app/agents/contracts.py::is_safe_evidence_ref` without modifying verbatim regex literals, and ensure rejected or malformed references never render as active links.
2. **Recommended Implementation Tasks:**
   - Export `isSafeEvidenceRef()` from `frontend/src/lib/agents-api.ts` blocking `..`, leading `/` immediately after `:`, and `//` while leaving `STRICT_EVIDENCE_REF_RE` verbatim.
   - Keep `test_frontend_backend_evidence_ref_regex_parity_static` passing unchanged.
   - Update form validation copy beneath `#inv-evidence-refs` to explicitly explain forbidden segments (`..`, leading `/`, `//`).
   - Render validated `evidence_refs_used` on `SpecialistResultCard` strictly as inert `<span>` elements (never `<a href>` / `<Link>`), filtering out unsafe refs defensively at render time as well as normalization time.
3. **Expected Files / Modules Affected:**
   - `frontend/src/lib/agents-api.ts`
   - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`
4. **Dependencies on Other Developers:**
   - **DJ (`b3a0d53`):** `backend/app/agents/contracts.py::is_safe_evidence_ref` exact rule set.
   - **Pranjal:** `_STRICT_EVIDENCE_REF_RE` literal parity and inline checks in `specialists/contracts.py` & `handoff_security.py`.
5. **Security & Architectural Considerations:**
   - Verbatim regex already blocks `%`, `\`, whitespace, control chars, and invalid prefixes; additional checks block `..`, leading `/` after `:`, and `//`.
   - Zero active hyperlinks generated from untrusted evidence references (prevents SSRF/open-redirect/URI-scheme confusion).
   - Backend remains authoritative (`HTTP 422`).
6. **Expected Deliverables:**
   - Exported `isSafeEvidenceRef()`, clear inline helper copy, inert evidence-reference display section.
7. **Acceptance Criteria:**
   - All traversal, leading-slash, double-slash, percent-encoded, backslash, whitespace, and unknown-scheme references return `false` and fail validation.
   - Valid refs (`alert:alrt-001`, `event:tenant-alpha/evt-100`, `rag:doc-123:chunk-2`, `mitre:T1059.001`, `ioc:ip/198.51.100.10`) pass and render as inert `<span>` badges.
   - Static pytest regex parity check exits `0`.
8. **Testing & Verification Strategy:**
   - Unit tests covering 13 invalid and 5 valid reference variants.
   - DOM assertion verifying valid ref has `closest("a") === null` and invalid refs are absent.
   - Live staging UI block checks for `rag:../escape`, `rag:/leading`, `rag:a//b` plus live staging API `HTTP 422` probes.
9. **Potential Risks & Blockers:**
   - Editing `STRICT_EVIDENCE_REF_RE` literal would break `test_frontend_backend_evidence_ref_regex_parity_static`.
   - JSX literal `//` inside `<code>` triggers ESLint `react/jsx-no-comment-textnodes` unless escaped (`{"//"}`).

---

## Day 129 — Summary Safety & Response UX (`SUMMARY-INJ-UX-01`, `SEC-124-03`)

1. **Objectives:**
   Ensure untrusted summary text can never visually impersonate system instructions, trusted alerts, or action authorization; document honestly that summary heuristic scanning policy is pending cybersecurity review; and distinguish all 5 execution outcome states clearly even inside `HTTP 200` envelopes.
2. **Recommended Implementation Tasks:**
   - Wrap `activeInvestigation.summary` and `result.summary` inside clearly labeled passive untrusted-data containers (`aria-label="Advisory untrusted data summary"` and `aria-label="Passive specialist summary"`).
   - Add input-surface scope disclosure beneath the summary `<textarea>` stating that free-text summaries are validated for control chars, credentials, and prohibited action directives, while heuristic prompt-injection scanning applies to structured payload telemetry fields (policy pending cybersecurity review).
   - Preserve the explicit `"heuristic-only (cannot guarantee safety)"` non-claim disclaimer whenever `untrusted_input_flags.injection_detected === true`.
   - Verify `Submission Response:` and active investigation banners unambiguously distinguish: (a) request accepted (async pending/running), (b) completed (advisory only), (c) partial results, (d) rejected/failed (including `HTTP 200`, `SEC-124-03`), and (e) unavailable/blocked (`unavailable`, `timeout`, `403`, `404`, `422`, `429`, `503`, `504`).
3. **Expected Files / Modules Affected:**
   - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`
4. **Dependencies on Other Developers:**
   - **Pranjal:** Summary-field prompt-injection scanning policy decision (must not invent independent security policy on frontend).
   - **DJ:** Serializer contract (`FlatSpecialistResultDTO`, `SEC-124-03` intentional `HTTP 200` envelope, `SEC-124-05` correlation ID note).
5. **Security & Architectural Considerations:**
   - Passive data containers must use muted styling with zero alert/error/action iconography or CTA buttons.
   - Never treat HTTP `200` alone as successful specialist execution; empty `completed` results must classify honestly as `empty_result`.
   - Heuristic non-claim (`heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`) must remain explicit.
6. **Expected Deliverables:**
   - Passive untrusted summary containers, input-surface scope copy, verified 5-state outcome banners.
7. **Acceptance Criteria:**
   - Prompt-injection prose in summary displays strictly inside passive untrusted-data container with no alert styling or action buttons.
   - Scope disclosure visible in the submission form.
   - All 5 outcome states (async accepted `202`, completed with findings, partial failure, rejected `200`, unavailable `200`) render distinct accurate banners.
   - Live `payload.events` injection triggers `sawHeuristicDisclaimer: true` in browser.
8. **Testing & Verification Strategy:**
   - Component tests for passive summary containers, scope disclosure, heuristic disclaimer, and all 5 outcome banner combinations.
   - Unintercepted live staging browser run submitting `payload.events` prompt-injection telemetry via `ThreatHuntingSpecialist`.
9. **Potential Risks & Blockers:**
   - Over-claiming summary scanning before Pranjal approves backend policy would violate truthfulness rules.
   - `SEC-124-05` 1-char correlation ID mismatch remains deferred to DJ.

---

## Day 130 — Browser E2E, Frontend Regression & Handover

1. **Objectives:**
   Prove all Day 127–129 changes end-to-end with unit/component tests, static checks, full uncached Jest regression, default `:8000` production build, static backend regex parity, and unintercepted live staging Microsoft Edge CDP browser E2E (`fetchInterceptionUsed=false`), then document results honestly.
2. **Recommended Implementation Tasks:**
   - Author `frontend/src/__tests__/day127-130-payload-evidence-summary-ux.test.tsx`.
   - Author `frontend/scripts/staging-phase5-live-day130-e2e.cjs` (preserving `day116` and `day126` E2E scripts untouched).
   - Run `npx tsc --noEmit`, `npm run lint`, focused Phase 5 Jest, full uncached Jest (`npm test -- --runInBand --no-cache`), default `:8000` `npm run build`, backend `test_frontend_backend_evidence_ref_regex_parity_static`, `DEFAULT_OPENAPI_PATHS=44`, and protected-file diff check.
   - Run unintercepted live staging Edge CDP E2E against `main.create_app()` (`APP_ENV=staging`, `AGENTS_ROUTES_ENABLED=true`, `47` OpenAPI paths, LLM/RAG/TI `false`, `fetchInterceptionUsed=false`).
   - Record `docs/security/integration/day127-130_Shreyash_implementation_report.md` and push ONLY `origin/feature/shreyash/day127-130`.
3. **Expected Files / Modules Affected:**
   - `frontend/src/__tests__/day127-130-payload-evidence-summary-ux.test.tsx`
   - `frontend/scripts/staging-phase5-live-day130-e2e.cjs`
   - `docs/security/integration/day127-130_Shreyash_implementation_report.md`
4. **Dependencies on Other Developers:**
   - **DJ:** Staging-only gate (`APP_ENV == 'staging'` AND `AGENTS_ROUTES_ENABLED is True`) integrated on `develop @ cbdccaa`.
   - **Pranjal:** Specialist behaviors (`ThreatIntelSpecialist` `503`/`partial_failure` on `payload.iocs`, `ThreatHuntingSpecialist` `HuntQueryDTO` + `untrusted_input_flags.injection_detected`).
5. **Security & Architectural Considerations:**
   - Zero `Fetch.enable` / browser mocking for live E2E (`fetchInterceptionUsed=false`).
   - Zero claim of live LLM inference (`liveLlmInferenceClaimed=false`).
   - Restore default `:8000` production build after staging `:18000` E2E; keep `backend/main.py` default `44` paths untouched.
   - Never modify `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/`, or teammate branches.
6. **Expected Deliverables:**
   - Passing Jest suite, passing live staging Edge CDP E2E suite, green static/build/parity checks, complete Day 127–130 implementation report, pushed `feature/shreyash/day127-130`.
7. **Acceptance Criteria:**
   - `tsc=0`, `eslint=0`, full uncached Jest `0`, default `:8000` `next build` `0` (`19/19`), regex parity `0`, `DEFAULT_OPENAPI_PATHS=44`, `PROTECTED_DIFF=` empty.
   - Live E2E exits `0` with `fetchInterceptionUsed=false`, `8/8` populated viewports clean, `0` console/page/storage/cookie/Ollama/Qdrant/spoofed-header errors, and `12/12` `HTTP 422` negative staging probes.
8. **Testing & Verification Strategy:**
   - Record exact commands, exit codes, passed/failed/skipped/deselected counts, host RAM, Edge version, durations, evidence class (`STATIC`/`MOCKED`/`FIXTURE`/`LIVE`/`BLOCKED`), and teardown status.
9. **Potential Risks & Blockers:**
   - Low host RAM (`RAM-HOST-01`, `999.3 MB` free at preflight) may trigger Jest timeouts on multi-field tests; Ollama/Qdrant offline blocks live LLM/RAG tests.
   - Windows temp log cleanup must close file handles after `proc.wait()` to avoid `WinError 32`.

---

# Part 2 — Advisory Recommendations Batch (Days 131–133 · Three Days · NOT AUTHORIZED / NOT STARTED)

> **Advisory Only:** Days 131–133 require explicit Project Owner authorization before branching or editing any code. No Day 131–133 tasks have been executed.

## Day 131 — Summary Policy Alignment & `SEC-124-05` Correlation-ID Parity *(Advisory Only)*

1. **Objectives:**
   Align frontend summary trust copy and tests with Pranjal's finalized `SUMMARY-INJ-UX-01` policy and DJ's `SEC-124-05` correlation-ID grammar decision.
2. **Recommended Implementation Tasks:**
   - Once Pranjal publishes summary-field scanning policy and DJ updates serializer/flag exposure (if adopted), update summary scope disclosure and warning banners to match exact backend semantics.
   - Add frontend regression tests for 1-char and leading-punctuation `X-Correlation-ID` edge cases matching DJ's reconciled grammar (`extractSafeCorrelationId()` / `asStrictSafeId()`).
3. **Expected Files / Modules Affected:**
   - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`
   - `frontend/src/lib/api.ts` *(only if shared correlation helper requires alignment)*
   - `frontend/src/__tests__/` *(new Day 131–133 test suite)*
4. **Dependencies on Other Developers:**
   - **Pranjal:** Formal `SUMMARY-INJ-UX-01` scanning policy decision.
   - **DJ:** Backend serializer update (if adopted) and `SEC-124-05` decision across `logging.py` vs Phase 5 `contracts.py`.
5. **Security & Architectural Considerations:**
   - Preserve heuristic non-claim (`heuristic_only=True`, `can_guarantee_safety=False`) and avoid false-positive noise on benign analyst text.
   - Avoid breaking Phase 1–4 correlation-header behavior.
6. **Expected Deliverables:**
   - Aligned UI warning/scope copy and correlation-ID edge-case tests.
7. **Acceptance Criteria:**
   - UI matches backend `untrusted_input_flags` behavior 1:1; correlation-ID handling consistent across backend & frontend without unhandled errors.
8. **Testing & Verification Strategy:**
   - Unit/component tests + targeted staging HTTP/UI check for `summary` telemetry and edge-case `X-Correlation-ID` headers.
9. **Potential Risks & Blockers:**
   - Blocked if Pranjal's policy or DJ's `SEC-124-05` decision is not finalized before Day 131.

## Day 132 — Remaining Payload DTO Coverage & Persistence ADR UI Readiness *(Advisory Only)*

1. **Objectives:**
   Evaluate adding compact optional `payload.technique_ids` / `payload.tactic_ids` (and `payload.detections` only if explicitly requested) and prepare frontend reload/outage UX verification if Project Owner selects Option B (Redis) in `ADR-P5-PERSIST-001`.
2. **Recommended Implementation Tasks:**
   - Add compact optional `technique_ids` / `tactic_ids` inputs inside the collapsible `<details>` block (reusing existing validator support in `agents-api.ts`).
   - If PO approves Option B (Redis ephemeral store), test reload persistence across refreshes, multi-worker idempotency consistency, and fail-closed `HTTP 503` Redis-outage banner.
3. **Expected Files / Modules Affected:**
   - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`
   - `frontend/src/__tests__/` *(Day 131–133 suite)*
4. **Dependencies on Other Developers:**
   - **DJ + Project Owner:** Formal `ADR-P5-PERSIST-001` selection (Option A vs B Redis vs C SQL `015+`; zero DDL without explicit sign-off).
5. **Security & Architectural Considerations:**
   - Maintain strict `TXXXX[.XXX]` / `TAXXXX` client checks, zero free-form JSON injection, zero client `tenant_id`.
   - Preserve compact `360x800` layout without horizontal overflow.
6. **Expected Deliverables:**
   - Optional `technique_ids`/`tactic_ids` inputs and persistence/outage verification evidence (if Option B approved).
7. **Acceptance Criteria:**
   - All existing `payload` invariants preserved; `8/8` viewports clean; Redis outage renders honest retryable `HTTP 503` with zero fabricated records.
8. **Testing & Verification Strategy:**
   - Unit tests + responsive viewport check + live staging reload test (if Option B implemented).
9. **Potential Risks & Blockers:**
   - Form clutter on mobile viewports; persistence work blocked unless PO approves Option B/C.

## Day 133 — Live `429`/`504` Browser QA & Week 20 Closeout Verification *(Advisory Only)*

1. **Objectives:**
   Close the remaining live browser verification gaps (`HTTP 429 Retry-After` and `HTTP 504` timeout) in isolated staging and prepare Week 20 frontend closeout handover.
2. **Recommended Implementation Tasks:**
   - Add isolated staging runner configuration (low-threshold rate limit env override or dedicated test harness flag — never modifying defaults) to trigger real `HTTP 429` with CORS-exposed `Retry-After` and verify `Rate Limit Exceeded (HTTP 429)` + wait hint in Edge CDP.
   - Verify real or explicitly labeled fault-injected `HTTP 504` timeout UI state (`Agent Execution Timed Out (HTTP 504)`).
   - Run full frontend regression (`tsc`, `lint`, uncached Jest, default `:8000` `next build`), static parity checks, and write Week 20 closeout report.
3. **Expected Files / Modules Affected:**
   - `frontend/scripts/` *(new isolated Day 133 E2E check, preserving prior scripts)*
   - `docs/security/integration/day131-133_Shreyash_implementation_report.md` *(future, NOT created now)*
4. **Dependencies on Other Developers:**
   - **DJ:** Staging runner guidance for low-threshold `WEEK7_RATE_LIMIT_PER_MINUTE` / controlled timeout budget.
   - **Pranjal:** Consolidated Week 20 security validation sign-off.
5. **Security & Architectural Considerations:**
   - Never lower production/default rate limits or weaken auth/RBAC checks.
   - Distinguish `LIVE` vs `MOCKED` / `CONTROLLED_LOCAL_SERVER` honestly (never mislabel fault-injected `504` as spontaneous live latency).
6. **Expected Deliverables:**
   - Live `429` (and documented `504`) browser evidence, green full regression, Week 20 frontend handover report.
7. **Acceptance Criteria:**
   - Browser displays `retry-after: <n>s` from real CORS-exposed `Retry-After` header with `fetchInterceptionUsed=false`; full regression green; zero protected-file edits.
8. **Testing & Verification Strategy:**
   - Unintercepted Edge CDP run + `tsc` + `eslint` + full uncached Jest + default `:8000` `next build`.
9. **Potential Risks & Blockers:**
   - Rate-limit test must not collide with `WEEK7_AUTH_RATE_LIMIT_PER_MINUTE=10` login limit; `RAM-HOST-01` continues blocking local Ollama/Qdrant on Shreyash workstation.
