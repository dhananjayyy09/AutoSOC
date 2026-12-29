# AutoSOC — Week 18 Daily Plan (Pranjal: Phase 5 Specialist Security Hardening & Adversarial QA)

- **Owner:** Pranjal *(Specialist Security Agents, Alert Triage, Threat Intelligence, IOC Investigation, Log Analysis, Threat Hunting, MITRE ATT&CK & Adversarial QA)*
- **Phase / Week / Window:** Phase 5 — Multi-Agent System | **Week 18** | **Days 120–123** *(Immutable 36-week / 11-phase roadmap preserved; **Days 124–126 and Phase 6 Explainability & Evidence Layer are strictly excluded and NOT started**)*
- **Verified Baseline:** `develop` / `origin/develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de` (`merge: integrate Day 117-119 into develop`, descendant of accepted `integration/day117-119 @ 3806990` and canonical handoff unification `aba6352`)
- **Feature Branch:** `feature/pranjal/day120-123` *(no merges into `develop` or `main`; no force-push, reset, or history rewrite)*
- **Ownership Boundary:** Pranjal owns `backend/app/agents/specialists/*` and specialist security/adversarial tests. DJ owns `AgentCommunicationBroker`, scheduler, HTTP routers, and persistence architecture. Shreyash owns frontend UI, API client, and browser QA. Zero duplicate schedulers; zero edits to DJ/Shreyash branches or protected docs (`ChangeLog.md`, `Decisions.md`, `Flow.md`).

---

## 1. Preflight Summary (`2026-12-29`, Pranjal Windows Host)

- **Git (`STATIC`):** Branched `feature/pranjal/day120-123` cleanly from verified `4cafedc035062f1f2c14790c6a5e1bd43da714de` (zero diff vs `3806990`). Read-only inspected `origin/feature/dj/day120-123 @ 6698994` and `origin/feature/shreyash/day120-123 @ 689c889` for contract coordination and conflict avoidance.
- **Host RAM (`LIVE`):** `16,004.8 MB` total, `2,593.6 MB` free (`< 3,072 MB` safe 3.2B threshold -> `RAM-HOST-01` active; zero forced `3.2B` loading).
- **Ollama (`LIVE` / `BLOCKED`):** `0.40.26` UP (`HTTP 200` on `:11434/api/tags`), pre-installed `all-minilm:latest` (`45 MB`, `384d`) & `llama3.2:latest` (`2.0 GB`); `llama3.2:1b` & `nomic-embed-text:latest` absent (`ENV-89-01`, zero unapproved pulls).
- **Docker Infra (`LIVE`):** `backend/verify.py` **`4/4 OK`** (`postgres 167.96ms`, `redis 1.99ms`, `qdrant 11.23ms`, `kafka 5.47ms`); Qdrant `/collections == []` (`autosoc_staging_demo_v1` untouched).

---

## 2. Week 18 Day-Wise Execution Schedule (Days 120–123 Only)

| Day | Scope & Security Objectives | Concrete Deliverables | Verification Gate | Status |
|---|---|---|---|---|
| **Day 120** | Audit all 6 specialist contracts & canonical `execute_chained_handoff()` path; review DJ's `Phase5_HTTP_API_Contract_Proposal.md` & `Phase5_Persistence_ADR.md` (`ADR-P5-PERSIST-001`) across serialization, error codes, `200`/`202`/`207`, pagination, correlation IDs, explicit `admin` tenant policy, evidence refs & tenant propagation; separate specialist-boundary vs HTTP-layer guarantees; record disagreements `SEC-120-ACTION-01`, `SEC-120-PAYLOAD-01`, `SEC-120-SERIALIZE-01`, `SEC-120-PERSIST-01`. | `docs/security/contracts/Phase5_Specialist_HTTP_Security_Requirements.md`, §4 in `Phase5_Route_Readiness_And_Contract_Reconciliation.md`, `Week18_Pranjal_Daily_Plan.md` | Static review + zero shared DTO freeze overreach | `COMPLETED` |
| **Day 121** | Harden demonstrated specialist boundary gaps (`GAP-121-01`..`GAP-121-06`) strictly inside `backend/app/agents/specialists/`: `22`-key action parity, recursive nested `tenant_id` check in `validate_specialist_request_security()`, recursive nested secret + action + prompt-injection scanning in `validate_specialist_output()` & `validate_upstream_result_for_handoff()`, all-5 evidence-ref surface checks in handoffs, and `ObservedEventRecord` metadata field (`host`/`process`/`source_type`/`event_category`/`event_type`) sanitization. Zero second scheduler; zero outbound network imports. | Targeted edits in `backend/app/agents/specialists/{contracts,triage_ti_ioc,log_hunt_mitre,handoff_security}.py` + `backend/tests/test_day121_specialist_boundary_hardening.py` | Compileall + Day 121 regression suite (`8/8` new; `35/35` combined) | `COMPLETED` |
| **Day 122** | Author comprehensive **15-scenario adversarial chained-handoff test suite** executing directly through DJ's canonical `AgentCommunicationBroker.execute_chained_handoff()` + `build_integrated_specialist_broker()` (zero alternate scheduler), with explicit threat, trust boundary, expected rejection/sanitized outcome, exact test ID, and honest evidence classification (`MOCKED`/`FIXTURE`/`LIVE`). | `backend/tests/test_day122_chained_handoff_adversarial_matrix.py` | 15/15 adversarial scenarios (`18/18` pytest items) pass through canonical broker path | `COMPLETED` |
| **Day 123** | Run full Phase 5 specialist + broker + adversarial suites, Phase 3–4 security regression suites, MITRE offline catalog (`14`/`64`) & governance/import/route audit; separate Pranjal-host live results from central-host blockers; author Pranjal handover section in consolidated report with advisory-only Days 124–126 recommendations (do NOT declare Week 18 formally accepted; do NOT begin Days 124–126). | `docs/security/integration/day120-123_implementation_report.md` (Pranjal section) + clean commit on `feature/pranjal/day120-123` | `compileall` `0`, `verify.py` `4/4`, Phase 5 unfiltered `107/107`, Phase 3–4 regression `233/233` (`13` deselected), Day 112 probes `4/2 skipped`, `GOVERNANCE_AUDIT=PASS` | `COMPLETED` *(Handover Submitted — Week NOT Formally Accepted)* |
| **Days 124–126** | **ADVISORY ONLY — NOT STARTED / NOT AUTHORIZED** | Advisory recommendations inside `day120-123_implementation_report.md` only | N/A | `NOT STARTED` |

---

## 3. Non-Negotiable Governance & Safety Locks
- Preserves `heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`, `advisory_only=True`, `action_authorization_granted=False`, `MAX_SPECIALIST_OUTPUT_BYTES=131_072`, `14`/`64` offline MITRE catalog, `10/10` code-level default flags `False`, `DEFAULT_OPENAPI_PATHS=44`, `13` untouched SQL migrations, zero prohibited imports (`openai`/`langgraph`/`langchain`/`shap`/`neo4j`), zero outbound network imports in `specialists/`, and zero edits to `ChangeLog.md`/`Decisions.md`/`Flow.md`.
