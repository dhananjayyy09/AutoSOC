# AutoSOC â€” Week 5 Daily Implementation Plan (Shreyash: Frontend)

**Owner:** Shreyash (Senior Frontend Engineer â€” Next.js, TypeScript, Tailwind, Dashboard UX, API Integration & Frontend Testing)
**Roadmap Position:** Phase 2 â€” Security Data Layer | Week 5: Parsing and Normalization
**Authoritative References:** [phase2-implementation-plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/phase2-implementation-plan.md), [security-data-contract.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/security-data-contract.md), [security-event-model.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/security-event-model.md)
**Verified Baseline:** `develop` (`24fed4b`, integrating `integration/day34` `38ae65f`)
**Active Branch:** `feature/shreyash/day35`
**Scope Notice:** This document tracks **Shreyash's** frontend engineering work only. DJ's backend storage/Redis/Kafka infrastructure and Pranjal's parsers/normalizers appear strictly as external API and data dependencies.

---

## 1. Continuity-Recovery Summary (Days 22â€“33 Verified from Git & Codebase)

No pre-existing `docs/security/weekly-plans/Week5_Shreyash_Daily_Plan.md` file existed at the Day 34 baseline. Completed work below is reconstructed strictly from verified Git commits and actual frontend modules on `develop` (`149818b`):

| Day | Verified Git Evidence | Completed Frontend Work (Shreyash Scope) | Classification |
| :--- | :--- | :--- | :--- |
| **Day 22** | `1b7eade` (merged `aa40e9f`) | Built `/events` ingestion workflow, raw envelope list, and normalized event inspection (`EventIngestionForm`, `RecentEventsList`, `NormalizedEventView`). | `ORIGINAL` / `CARRY-FORWARD` |
| **Day 23** | `183cd23` (merged `48a4fb9`) | Aligned live ingestion integration, added `auth` source filtering, and rendered normalization provenance fields. | `CARRY-FORWARD` |
| **Day 24** | `0ca590d` (merged `02cfef9`) | Added browser-side `IngestionEnvelope` construction (UUID v4, SHA-256) and Zeek `conn.log` TSV details presentation. | `ORIGINAL` / `CARRY-FORWARD` |
| **Day 25** | `4ddef9e` (merged `bfcdfb9`) | Added Zeek `dns.log` selector option, DNS sample loader, and Zeek DNS query/response detail card. | `ORIGINAL` / `CARRY-FORWARD` |
| **Day 26** | `e7fc98d` (merged `56bce1b`) | Hardened UTF-8 65,536-byte validation, SHA-256 fallback hashing, and duplicate-submission locks. | `CARRY-FORWARD` |
| **Day 27** | `725ec16` (merged `e1e85e6`) | Delivered `NormalizedEventExplorer` bounded filtering, sorting, pagination, and deep event inspection. | `ORIGINAL` / `CARRY-FORWARD` |
| **Day 28** | `c434a2e` (merged `0d131d6`) | Delivered Detections Dashboard (`DetectionDashboard`, `DetectionDetailPanel`) consuming normalized evidence summaries. | `CARRY-FORWARD` |
| **Days 29â€“30** | `fc24c07`, `459cf27`, `fe7131a` | Implemented Detection Lifecycle controls/history UI and concurrency/stale-request reliability safeguards. | `CARRY-FORWARD` |
| **Day 31** | `77cbfeb` (merged `670967d`) | Strengthened API envelope/UUID validation, error classification, secret redaction, and failure-state UI tests. | `CARRY-FORWARD` |
| **Day 32** | `a39ffd4` (merged `35ea800`, `599092e`) | Audited normalized event TypeScript contracts against backend `NormalizedEventResponse`, hardened nullables and unsafe metadata sanitization, and added adversarial security + contract regression tests. | `CARRY-FORWARD` |
| **Day 33** | `01139e2` (merged `abafd01`, `a644f30`, `149818b`) | Corrected Sysmon form to `Sysmon (XML only)` with valid EventID=1 XML sample, added backend `SourceTypeEnum` filter-only parity (`windows_event_log`, `auditd`, `osquery`), surfaced `possible_duplicate` Explorer badges + `raw_truncated`/`timestamp_future`/`timestamp_stale` detail indicators, and aligned 64 KiB HTTP 422 guidance. | `CARRY-FORWARD` |
| **Day 34** | `38ae65f` (merged into `develop` `24fed4b`) | Added Validation & Integrity Flags, Process & Identity Metadata, and collapsible redacted `metadata.source_fields` panels; expanded Zeek selector to 7 log types + `sudo`/`su` auth samples + `windows_event_log` active ingestion option; updated Day 34 Jest suites (`30/30` sequential pass reported). | `CARRY-FORWARD` |

---

## 2. Day 34 Plan â€” Structured Metadata Sections, 7-Log Zeek Selector & Auth Examples

> Note: The original Day 2 Phase 2 plan defines Week 5 parsing/normalization outputs without prescribing calendar-day frontend subtasks. Day 34 reflects the agreed frontend alignment scope.

### Objectives & Tasks

| Task ID | Task | Classification | Target Files | External Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **D34-F1** | **Validation & Integrity Flags panel** inside `NormalizedEventView`: surface strict boolean `possible_duplicate`, `raw_truncated`, `timestamp_future`, `timestamp_stale` only from validated backend metadata (never inferred client-side; `false` never shown as active warning; empty metadata suppressed). | `PROPOSED` | `frontend/src/features/events/normalized-event-view.tsx`, `frontend/src/lib/api.ts`, `frontend/src/types/index.ts` | DJ Day 33/34 `possible_duplicate` & Stage 4 metadata flag propagation in backend API responses. |
| **D34-F2** | **Process & Identity Metadata panel** inside `NormalizedEventView`: safely render `pid`, `parent_pid`, `parent_process`, `process_path`, `user_domain`, `hashes`, `tags` only when actually populated (no `[object Object]`, zero-PID safe, empty arrays suppressed). | `ORIGINAL` / `PROPOSED` | `frontend/src/features/events/normalized-event-view.tsx`, `frontend/src/types/index.ts` | Pranjal normalizer `EventMetadata` fields (`pid`, `parent_pid`, `parent_process`, `process_path`, `user_domain`, `hashes`, `tags`). |
| **D34-F3** | **Source-Native Fields (`metadata.source_fields`) fallback panel**: render source-native dictionaries from Sysmon, Suricata, Zeek, and Auth/Windows EventLog records preserving source field names, nested objects/arrays, collapsible keyboard-accessible container, word-wrapping for large values, and UI secret/credential defense-in-depth redaction. | `ORIGINAL` / `PROPOSED` | `frontend/src/features/events/normalized-event-view.tsx`, `frontend/src/lib/api.ts`, `frontend/src/types/index.ts` | Pranjal parser/normalizer `source_fields` isolation & redaction contract. |
| **D34-F4** | **Zeek 7-Log Selector & Auth/Windows Examples** in `EventIngestionForm`: expand `#zeek-log-type` to `conn`, `dns`, `http`, `ssl`, `files`, `weird`, `notice` (submitting via `source_type: "zeek"`), update `auth` guidance/examples (`sshd`, `sudo`, `su`), keep Sysmon `XML only`, provide a truthful Windows EventLog XML envelope example in Manual mode (`EventID 4624`), and avoid advertising `windows_event_log` / `auditd` as active ingestion sources until backend parser integration lands on `develop`. | `PROPOSED` | `frontend/src/features/events/event-ingestion-form.tsx`, `frontend/src/types/index.ts` | Pranjal Day 34 parser branch (`feature/pranjal/day34`) for `http`/`ssl`/`files`/`weird`/`notice` TSV, Linux `sudo`/`su`, and `windows_event_log` XML support. |
| **D34-F5** | **Type safety & Day 34 Frontend Test Suite**: extend `NormalizedEventMetadata` & `ZeekLogType` without `any`, update outdated 2-log Zeek test assertions, and add comprehensive Jest tests across integrity flags, process/identity fields, source-native fields, and ingestion form truthfulness. | `ORIGINAL` / `PROPOSED` | `frontend/src/__tests__/day34-event-details-ingestion.test.tsx`, `day24-zeek-integration.test.tsx`, `day25-zeek-dns-integration.test.tsx` | None (mocked API boundary verified; live backend integration tested after merge). |

### Day 34 API Contracts Used
- `POST /api/v1/events/ingest`: Strict `IngestionEnvelope` (`ingestion_id`, `source_type`, `sensor_id`, `ingest_time`, `raw_hash`, `raw_payload`, `ConfigDict(extra="forbid")`, 65,536-byte UTF-8 raw payload limit).
- `GET /api/v1/events/normalized` & `GET /api/v1/events/normalized/{event_id}`: `NormalizedEventResponse` carrying top-level normalized schema + `EventMetadata` (`possible_duplicate`, `raw_truncated`, `timestamp_future`, `timestamp_stale`, `pid`, `parent_pid`, `parent_process`, `process_path`, `user_domain`, `hashes`, `tags`, `source_fields`).

### Day 34 Acceptance Criteria
1. Validation & Integrity Flags render strictly from verified boolean backend metadata with zero client-side timestamp heuristics or false-positive warnings.
2. Process & Identity Metadata renders present `pid`, `parent_pid`, `parent_process`, `process_path`, `user_domain`, `hashes`, `tags` cleanly with zero `[object Object]` or empty panels.
3. `metadata.source_fields` displays Sysmon, Suricata, Zeek, and Auth/Windows native keys safely across nested objects, arrays, unknown future keys, large payloads, and redacted secrets.
4. All seven Zeek log types (`conn`, `dns`, `http`, `ssl`, `files`, `weird`, `notice`) are selectable and submit via `source_type: "zeek"`; Windows/Linux auth examples match Pranjal's contract; Sysmon remains XML-only; `windows_event_log`/`auditd` are not falsely advertised as supported ingestion sources prior to backend merge.
5. `npx tsc --noEmit`, `npm run lint`, `npm run build`, and focused + full Jest suites pass.

---

## 3. Day 35 Plan & Execution Status â€” Week 5 Contract Verification & Live Browser E2E Sign-Off

> Note: Week 6 detection UI work must not begin until Day 35 Week 5 verification and live integration sign-off complete.

| Task ID | Task | Classification | Status | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **D35-F1** | **Normalized-Event Contract & Post-Merge Selector Sync**: verified frontend `SupportedParserSource` (`zeek`, `suricata`, `sysmon`, `auth`, `windows_event_log`), 7 Zeek log types (`conn`, `dns`, `http`, `ssl`, `files`, `weird`, `notice`), Explorer `SOURCE_OPTIONS`/`STATUS_OPTIONS`/`CATEGORY_OPTIONS`, nullable `NormalizedSecurityEvent` fields, metadata flags, and secret redaction against integrated `develop` (`24fed4b` / `38ae65f`). | `CARRY-FORWARD` / `PROPOSED` | **VERIFIED** | `tsc --noEmit` (0), `npm run lint` (0), Jest focused (9 suites / 69 tests), full `--runInBand` (31 suites / 389 tests), full `--maxWorkers=2` (31 suites / 389 tests), plus `day35-layout-verification.test.tsx`. |
| **D35-F2** | **Live Stack Browser E2E Campaign**: executed Playwright headless Microsoft Edge (`158.0.4370.45`) against live Next.js (`localhost:3000`) + FastAPI (`localhost:8000`) + Docker Postgres/Redis/Qdrant/Kafka across `/`, `/dashboard`, `/events`, `/detections`, `/alerts`; fixed critical production build CSS omission (`next build --webpack` -> `next build`) and responsive layout/mobile drawer + `#main-content` skip-link defects (`1440x900`, `768x1024`, `390x844`). Google Chrome was absent on host (`DevToolsActivePort` root cause); route-mocked Edge test also exercised `raw_truncated`/`timestamp_future`/`timestamp_stale`/`>1200`-char toggle. | `ORIGINAL` / `PROPOSED` | **VERIFIED** | Edge `158.0.4370.45` E2E run (`E2E_EXIT:0`), SSR HTML checks (`200 OK` with CSS & `#main-content`), zero uncaught `pageerror`, zero horizontal overflow on desktop/tablet/mobile (`docScrollWidth === innerWidth`). |
| **D35-F3** | **Week 5 Frontend Closeout Documentation**: recorded complete Week 5 verification matrix, environment limitations (no Chrome binary on host; `raw_truncated`/`timestamp_future`/`timestamp_stale` checked via Jest + route-mocked Edge), and Week 6 handoff readiness without starting Week 6 features. | `PROPOSED` | **VERIFIED** | Updated `Week5_Shreyash_Daily_Plan.md`, committed Day 35 fixes/tests cleanly on `feature/shreyash/day35`, verified all listeners stopped (`NO_LISTENERS_3000_8000`). |


### Central Integration Verification & Closure (`integration/day35`)
- **Unified Post-Merge Verification on `integration/day35`:** `npx tsc --noEmit` (`0`), `npm run lint` (`0 errors, 0 warnings`), focused `day35-layout-verification.test.tsx` (`1/1` suite, `3/3` tests), full serial Jest (`31/31` suites, `389/389` tests), full parallel Jest `--maxWorkers=2` (`31/31` suites, `389/389` tests), `npm run build` (`17/17` static pages), SSR HTML `HTTP 200` on `/dashboard`, `/events`, `/detections`, `/alerts`, and live Playwright browser E2E (`Microsoft Edge Chromium 158.0.4370.45`, zero `pageerror`, zero failed network requests, zero horizontal overflow across `1440x900` / `768x1024` / `390x844`).
- **Remaining Non-Blocking Limitations Preserved:** Google Chrome unavailable on host (Edge Chromium used cleanly); `raw_truncated`, `timestamp_future`, and `timestamp_stale` badge/banner paths verified via Jest + route-mocked Edge check rather than live backend clock-skew/truncation ingestion fixtures. Phase 2 Week 5 formally closed (`INTEGRATION ACCEPTED WITH NON-BLOCKING LIMITATIONS`).
