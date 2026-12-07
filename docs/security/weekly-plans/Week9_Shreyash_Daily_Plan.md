# AutoSOC — Week 9 Shreyash Implementation Plan (Knowledge Explorer, Retrieval Contracts & Semantic Evidence UI)

- **Document Status:** `DAYS 57–58 COMPLETE ON DEVELOP @ aff1879 | DAYS 59–63 PLANNED (NOT STARTED)`
- **Owner:** Shreyash *(Frontend Architecture, Next.js Dashboard, TypeScript API Contracts, Knowledge Explorer, Accessibility & Browser QA)*
- **Roadmap Phase / Week:** Phase 3 — Threat Intelligence and Knowledge Layer (`Weeks 8–11`, Days `50–77`) | **Week 9 (`Days 57–63`)**
- **Accepted Baseline Inspected:** `develop` / `origin/develop` at `aff1879` (`merge: integrate AutoSOC Day 56` over `d21bc97` / `878bc90` / `e531bf0` / `ae37da8`)
- **Implementation Report Target (Days 57–58):** [day57-58_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day57-58_shreyash_implementation_report.md)
- **Prior Week Reference (Untouched):** [Week8_Shreyash_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week8_Shreyash_Daily_Plan.md) *(Week 8 plan preserved intact)*

---

## 1. Phase 3 and Week 9 Objectives

- **Immutable Roadmap Context:** Phase 3 spans `Weeks 8–11` (`Days 50–77`). Week 8 (`Days 50–56`) established the TI sources/IOC explorer, MITRE ATT&CK explorer, `/knowledge` baseline, provenance/lifecycle/trust separation, and cross-route deep linking while keeping Phase 3 HTTP routes guarded behind `@provisional` `404`/`501` handling until backend router mounting.
- **Week 9 Frontend Objectives (`Days 57–63`):**
  1. Resolve Day 56 inherited quality items cleanly: eliminate the duplicate deep-link `GET /api/v1/knowledge/documents/{document_id}` on `/knowledge?documentId=...` (`D56-21`) without disabling React StrictMode, and fix the `PipelineStatsPanel` async `act(...)` test synchronization warning in [day36-week6-readiness.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day36-week6-readiness.test.tsx) (`D56-26`).
  2. Reconcile and freeze bounded read-only TypeScript request, validation, and error/status contracts for **`POST /api/v1/knowledge/retrieve`** aligned 1:1 with backend `RAGQueryRequest` (`extra="forbid"`), `RAGMetadataFilter` (`extra="forbid"`), `RAGRetrievalResult`, `RAGRetrievedChunk`, `RAGRetrievalStatusEnum`, and HTTP `422`/`503`/`504`/`500`/`404` handler mappings in [contracts.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/contracts.py) and [knowledge.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/knowledge.py).
  3. Deliver a read-only **Semantic Knowledge Retrieval Explorer** panel inside `/knowledge` ([knowledge-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx)) rendering untrusted retrieved chunks as strictly inert text with similarity metadata (only when supplied), `ProvenanceLifecycleBadges`, honest `RagRetrievalStatus` states (`success`, `empty`, `disabled`, `unconfigured`, `invalid_query`, `timeout`, `unavailable`, `error`), safe URL handling, and validated read-only deep links to `KnowledgeDocumentDetailPanel`, `/mitre`, and `/threat-intelligence`.
  4. Prepare live post-mount integration verification once DJ & PO approve backend Phase 3 router mounting (`013` Decision `#6`, `014+` DDL, `TI_ENABLED`, `KNOWLEDGE_RAG_ENABLED`) and host Ollama availability, followed by Week 9 cross-entity correlation UX and closure (`Days 59–63`).
- **Phase Boundaries Enforced:** Strictly zero Phase 4 LLM narrative answers, AI chat, prompt editors, LangGraph/multi-agent panels, SHAP plots, OpenAI integration, Neo4j attack graphs, SOAR/containment buttons, manual TI feed triggers, or Qdrant upsert/delete controls across all of Week 9.

---

## 2. Week 9 Day-by-Day Schedule (`Days 57–63`)

### Day 57 — Knowledge Explorer Contract Hardening & Frontend Test Cleanup `[COMPLETED]`
- **Objective:** Eliminate Day 56 frontend regressions (`D56-21`, `D56-26`) and freeze strict, bounded TypeScript contracts and validators for `POST /api/v1/knowledge/retrieve`.
- **Tasks:**
  1. Fix duplicate deep-link GET in [knowledge-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx) caused by `documentsResult` re-triggering the detail effect when list hydration settles (`D56-21`); enforce request-key / sequence deduplication preserving loading, error, `Retry`, and React StrictMode behavior.
  2. Eliminate the React `act(...)` warning in [day36-week6-readiness.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day36-week6-readiness.test.tsx) (`D56-26`) by properly synchronizing `PipelineStatsPanel` + `useRealtimeAlerts` async resolution inside test assertions without suppressing warnings or weakening assertions.
  3. Inspect backend `RAGQueryRequest`, `RAGMetadataFilter`, `RAGRetrievalResult`, `RAGRetrievedChunk`, and `endpoints/knowledge.py` (`/retrieve`) and freeze matching TypeScript interfaces, query/filter bounds (`MAX_RAG_QUERY_LENGTH = 1000`, `MAX_RAG_TOP_K_CEILING = 50`, `min_score` in `[0.0, 1.0]`, single-line control/bidi rejection, strict ATT&CK `Txxxx`/`Txxxx.xxx` and `TAxxxx` formats, `source_id`, `ioc_ref` (`max 256`), `ioc_type`, `verdict`, strict booleans), normalizers, and failure/status mapping in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts) and [lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts). Reconcile 1:1 with backend `RAGMetadataFilter` (`extra="forbid"`): supports `ioc_ref` and singular `domain` (rejects plural `domains`).
- **Affected Modules:** `frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx`, `frontend/src/__tests__/day36-week6-readiness.test.tsx`, `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`.
- **Dependencies:** DJ backend `RAGQueryRequest`/`RAGRetrievalResult` schemas (`contracts.py`) & handler responses (`endpoints/knowledge.py`); Pranjal `REQ-OUTPUT-004` & `FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS` parity.
- **Deliverables:** Deduplicated deep-link fetch, clean `day36` Jest suite (`0` `act(...)` warnings), frozen retrieval DTOs/validators, focused contract/validator unit tests.
- **Acceptance Criteria & Tests:** Deterministic regression tests proving strictly `1` detail GET after mount/list hydration + working `Retry` & StrictMode + valid/invalid retrieval payload & status handling (`success` through `error` + HTTP `404`/`422`/`503`/`504`).

### Day 58 — Read-Only Semantic Knowledge Retrieval Explorer (`/knowledge`) `[COMPLETED]`
- **Objective:** Add a safe, read-only Semantic Knowledge Retrieval section on `/knowledge` grounded strictly in backend `POST /api/v1/knowledge/retrieve` contracts without LLM synthesis or write actions.
- **Tasks:**
  1. Build a reusable [knowledge-retrieval-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-retrieval-panel.tsx) integrated inside [knowledge-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx).
  2. Provide bounded search controls matching backend `RAGQueryRequest` / `RAGMetadataFilter`: query input (`max 1000`), `top_k` (`1..50`), `min_score` (`0..1`), `domain`, `mitre_technique`, `mitre_tactic`, `source_id`, `ioc_ref` (`max 256`), `ioc_type`, `verdict`, and `exclude_expired` / `exclude_revoked` / `exclude_untrusted` toggles.
  3. Render retrieved chunks strictly as inert untrusted evidence (`score`, `domain`, `collection_version`, `chunk_index` / `total_chunks`, `source_id` / `source_version`, `collected_at`, `ProvenanceLifecycleBadges`, `curated://` passive handling, `validateSafeExternalHttpUrl` link blocking, zero `dangerouslySetInnerHTML`).
  4. Render all 8 `RagRetrievalStatus` states honestly (`success`, `empty`, `disabled`, `unconfigured`, `invalid_query`, `timeout`, `unavailable`, `error`) plus `@provisional` HTTP `404`/`501` unmounted notices cleanly without fabricating scores, chunks, or model availability.
  5. Wire validated read-only deep links from retrieved chunks to `KnowledgeDocumentDetailPanel`, `/mitre`, and `/threat-intelligence`.
- **Affected Modules:** `frontend/src/features/knowledge/{knowledge-retrieval-panel.tsx,knowledge-explorer-dashboard.tsx,index.ts}`, `frontend/src/__tests__/day57-58-knowledge-retrieval.test.tsx`.
- **Dependencies:** DJ router mount status (`router.py` still unmounted at `30` routes), Ollama availability (`D56-06`), Pranjal untrusted chunk rendering & sanitization rules.
- **Deliverables:** Read-only retrieval UI, inert chunk cards, Day 57–58 Jest tests, full `tsc`/`lint`/`jest`/`build` pass, 5-viewport Edge/Chrome CDP QA, and [day57-58_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day57-58_shreyash_implementation_report.md).
- **Acceptance Criteria & Tests:** `0` TS/lint errors, `0` failed Jest tests, clean production build, `0` horizontal overflow across `5` viewports, `0` `act(...)` warnings, and all unsafe/write-action/inertness tests green.

### Day 59 — Live Phase 3 Router Mount Smoke Verification & Auth/RBAC Alignment `[PLANNED — NOT STARTED]`
- **Objective:** Pending PO approval of Migrations `013`/`014+` and backend mounting in `router.py`, verify live unmocked HTTP responses across `/api/v1/threat-intelligence/*`, `/api/v1/mitre/*`, and `/api/v1/knowledge/*` (`200`, `401`, `403`, `422`, `503`, `504`).
- **Tasks:** Probe updated `/openapi.json`; run authenticated (`analyst`, `admin`) and unauthenticated / restricted (`read_only`) live requests; remove `@provisional` HTTP `404` wording ONLY on verified live endpoints; verify latency and pagination under real PostgreSQL/Qdrant rows.
- **Affected Modules:** `frontend/src/lib/api.ts`, `frontend/src/features/{threat-intelligence,mitre,knowledge}/`.
- **Dependencies:** DJ backend router mounting (`D56-13`), Decision `#6` / `#7` auth parity, live Docker (`Postgres`/`Qdrant`/`Redis`) & PO authorization.
- **Deliverables:** Live smoke test evidence and Day 59 verification notes.

### Day 60 — Cross-Entity Phase 3 Investigation Context & Read-Only Evidence Pivot UX `[PLANNED — NOT STARTED]`
- **Objective:** Streamline operator workflows pivoting between semantic retrieval hits, curated documents, MITRE techniques, and IOC records without duplicating filters or leaking sensitive context in URLs.
- **Tasks:** Add consistent context breadcrumbs / filter handoffs from retrieval results into curated document filtering, TI IOC search (`extractSafeIocDeepLinkTarget`), and MITRE tactic/technique exploration; verify URL state determinism (`popstate`) and focus restoration.
- **Affected Modules:** `frontend/src/navigation/phase3-navigation.ts`, `frontend/src/features/knowledge/`, `frontend/src/features/threat-intelligence/`, `frontend/src/features/mitre/`.
- **Dependencies:** Pranjal SQL-to-Qdrant provenance & correlation consistency; Day 59 live route stabilization.
- **Deliverables:** Cross-entity pivot hardening and navigation regression tests.

### Day 61 — Multi-Domain Playbook, Provenance Conflict & Trust Surface Enhancements `[PLANNED — NOT STARTED]`
- **Objective:** Surface multi-source conflict indicators, playbook attribution metadata, and embedding model/collection compatibility diagnostics transparently in `/threat-intelligence` and `/knowledge` read-only views.
- **Tasks:** Display source conflict annotations (`CONFLICTING`, per-source observation summaries when returned by backend), playbook collection diagnostics, and non-eligible historical record explanations without client-side verdict inference.
- **Affected Modules:** `frontend/src/features/threat-intelligence/`, `frontend/src/features/knowledge/`, `frontend/src/types/index.ts`.
- **Dependencies:** DJ SQL+Qdrant composed filtering (`D56-25`) and live Ollama embedding diagnostics (`D56-06`).
- **Deliverables:** Read-only provenance conflict display & component tests.

### Day 62 — Week 9 Security Fuzzing, Accessibility Sweep & Live Docker/Ollama Browser QA `[PLANNED — NOT STARTED]`
- **Objective:** Execute exhaustive Week 9 adversarial UI testing (prompt-injection retrieval excerpts, long chunk wrapping, malformed query inputs, Bidi/XSS vectors, RBAC failures) and full 5-viewport live browser QA.
- **Tasks:** Expand frontend adversarial security suites; verify keyboard navigation (`Tab`/`Shift+Tab`/`Enter`/`Escape`), screen-reader alerts (`aria-live`), focus rings, and zero horizontal overflow across `1440×900`, `1024×768`, `768×1024`, `390×844`, `360×800`.
- **Affected Modules:** `frontend/src/__tests__/`, Phase 3 features.
- **Dependencies:** Stable backend Week 9 endpoints and Pranjal security test vectors.
- **Deliverables:** Zero-regression static/Jest/build/CDP QA sign-off.

### Day 63 — Week 9 Central Integration, Regression Closure & Week 10 Handoff `[PLANNED — NOT STARTED]`
- **Objective:** Reconcile Shreyash's Week 9 frontend branch with DJ and Pranjal during Week 9 central integration and prepare clean Week 10 Phase 3 handoff.
- **Tasks:** Reconcile TypeScript DTOs against final Week 9 backend signatures; run complete static, sequential Jest, production build, and live full-stack browser verification gates; write Week 9 integration closure report & Week 10 recommendations.
- **Affected Modules:** `docs/security/integration/`, `docs/security/weekly-plans/Week9_Shreyash_Daily_Plan.md`, `frontend/src/`.
- **Dependencies:** DJ and Pranjal Week 9 completion & central merge.
- **Deliverables:** Week 9 closure report and verified frontend release candidate.

---

## 3. Backend Dependencies & Approval Gates

| Dependency | Owner | Current Status at Week 9 Start (`develop @ aff1879`) | Frontend Handling |
|---|---|---|---|
| **SQL Migrations `013` (Decision `#6`) & `014+` (`TI_PERSISTENCE_ENABLED`)** | DJ / PO | Unapproved (`12` SQL files `001..012` only) | Keep TI/Knowledge persistence indicators strictly honest & conditional |
| **Phase 3 FastAPI Route Mounting (`/api/v1/threat-intelligence/*`, `/api/v1/mitre/*`, `/api/v1/knowledge/*`)** | DJ / PO | Unmounted (`router.py` mounts `30` Phase 1–2 routes; Phase 3 returns `404`) | Keep `@provisional` markers and `404`/`501` graceful pending banners |
| **Host Ollama & `KNOWLEDGE_EMBEDDING_PROVIDER` (`D56-06`/`D56-15`)** | DJ / Infra | Offline / `"unconfigured"` | Surface `unconfigured` / `disabled` / `unavailable` / `timeout` states honestly without mocks |
| **`RAGQueryRequest` vs UI Filter Scope (`RAGMetadataFilter`)** | DJ & Pranjal | `extra="forbid"`: accepts `domain` (singular), `source_id`, `tenant_id`, `document_id`, `mitre_technique`, `mitre_tactic` (`TAxxxx`), `ioc_ref` (`<=256`), `ioc_type`, `verdict`, `exclude_*` (not plural `domains`) | Match wire payload 1:1 with `RAGQueryRequest` / `RAGMetadataFilter`; document plural `domains` discrepancy without inventing unsupported fields |
| **`endpoints/knowledge.py:/retrieve` HTTP Mapping** | DJ | Returns HTTP `200` (`success`/`empty`), `422` (`invalid_query`), `504` (`timeout`), `503` (`disabled`/`unconfigured`/`unavailable`), `500` (`error`), plus `401`/`403` RBAC | Normalize both `200` `RAGRetrievalResult` envelopes and HTTP `422`/`503`/`504`/`500` errors into explicit `RagRetrievalStatus` states without converting failures to `empty` |

---

## 4. Browser QA and Accessibility Requirements

- **5 Required Viewports:** `1440×900`, `1024×768`, `768×1024`, `390×844`, `360×800` across `/knowledge`, `/threat-intelligence`, `/mitre`, and Phase 2 regression pages (`/alerts`, `/incidents`, `/detections?tab=sigma`, `/events`) with `0` horizontal overflow (`scrollWidth <= innerWidth`).
- **Accessibility:** Semantic landmarks (`<nav>`, `<main>`, `<section>`), strict heading hierarchy (`h1` -> `h2` -> `h3`), labeled form controls, `role="status"` / `role="alert"` with `aria-live`, keyboard `Tab`/`Shift+Tab`/`Escape` handling, and deterministic `data-focus-restore-key` focus restoration after detail exit.
- **Security Rendering:** Strict inert JSX text rendering for chunk excerpts and metadata (`whitespace-pre-wrap break-words`), zero `dangerouslySetInnerHTML`, `curated://` passive handling, `http:`/`https:`-only external links, control/bidi/zero-width rejection, and zero write/ingest controls.

---

## 5. Completion Evidence & Deviations *(Updated Upon Day 57–58 Completion)*

- **Day 57–58 Completion Evidence (Verified Post-Final Edit):**
  - **Fix `D56-21` (`/knowledge?documentId=doc-demo` duplicate GET):** Fixed [knowledge-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx) by removing `documentsResult` from the detail-fetch dependency list, adopting `resolvedDetailKeyRef` + `detailReqSeqRef` + `missingOrUnmounted` derived status without disabling React StrictMode. Proven by `day57-58-knowledge-retrieval.test.tsx` (1 GET across list settlement + StrictMode abort recovery + working `Try Again`) AND live production Edge CDP (`detailGetCount: 1`).
  - **Fix `D56-26` (`PipelineStatsPanel` React `act(...)` warning):** Fixed async test synchronization in [day36-week6-readiness.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day36-week6-readiness.test.tsx) (`AlertsPage` + `DashboardPage`), eliminating `act(...)` stderr warnings completely across all 51 Jest suites without weakening assertions or suppressing console output.
  - **Contracts & Read-Only Retrieval UI (`Day 57–58`):** Froze bounded `RagMetadataFilterPayload` / `RagQueryRequestPayload` / `RagRetrievalResponse` in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts), added `validateRagQueryRequest` / `normalizeRagMitreTacticIdParam` / `queryKnowledgeRetrieveProvisional` in [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts), built [knowledge-retrieval-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-retrieval-panel.tsx), wired it cleanly inside [knowledge-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx) with preserved hidden retrieval state for `Escape` focus restoration, and added [day57-58-knowledge-retrieval.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day57-58-knowledge-retrieval.test.tsx) (`6/6` mocked tests).
  - **Validation Results:** `npx tsc --noEmit` (`0` errors), `npm run lint` (`0` errors, `0` warnings), sequential `npx jest --runInBand --no-cache` (`51/51` suites, `523/523` mocked tests, `107.11 s`, `0` warnings), `npm run build` (`18/18` static pages, compiled `2.8 s` / TS `14.0 s`), live `uvicorn` (`127.0.0.1:8000`, `30` OpenAPI routes, Phase 3 unmounted) + `next start` via headless Microsoft Edge (`Edg/158.0.4370.61`) CDP (`35/35` viewport checks across `1440×900`, `1024×768`, `768×1024`, `390×844`, `360×800` with `0` overflow and `0` console/runtime errors), and explicitly labeled CDP `Fetch.enable` verification of simulated `success` / `empty` / `disabled` / `unconfigured` / `invalid_query` / `timeout` / `unavailable` retrieval states and `360×800` long-chunk wrapping.
- **Documented Deviations / Coordinate-Only Backend Notes:**
  1. Prompt `§4 Task C` listed `domains` and `ioc_ref`. Initial baseline `aff1879` lacked `ioc_ref`, and DJ's shared Day 57–58 backend reconciliation added `ioc_ref: Optional[str]` (`max_length=256`, `_sanitize_single_line`) to `RAGMetadataFilter`; frontend TypeScript contracts, `validateRagQueryRequest`, and `KnowledgeRetrievalPanel` (`IOC Ref` input) are reconciled 1:1 with `filters.ioc_ref`. Plural `domains` remains unsupported by `RAGMetadataFilter` (`extra="forbid"`), so frontend keeps singular `domain`, normalizes canonical Enterprise tactic slugs to `TAxxxx`, and rejects unknown `domains` cleanly without inventing unsupported wire fields.
  2. Live Chrome DevTools `DevToolsActivePort` remained absent (`ENOENT`), so live browser verification ran via headless Microsoft Edge (`Edg/158.0.4370.61`) CDP while Docker services (`Postgres`, `Redis`, `Qdrant`, `Kafka`) were healthy locally and Phase 3 FastAPI routers remained unmounted (`HTTP 404`).
