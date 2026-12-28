# AutoSOC — Day 114 Implementation Plan & Report (Pranjal)
## Phase 5 · Week 17 · Triage, Threat Intelligence & IOC Specialist Logic

- **Developer:** Pranjal
- **Branch:** `feature/pranjal/day113-116`
- **Status:** `PLANNED` *(created prior to implementation per Section 8)*

---

## 1. Planned Scope & Security Requirements
1. Implement `backend/app/agents/specialists/triage_ti_ioc.py` adhering strictly to `SecuritySpecialistProtocol` (`contracts.py`):
   - **`AlertTriageSpecialist` (`agent.security.triage`, task `alert_triage`):**
     - Validates server-verified `tenant_id`, rejects conflicting client/alert tenant scopes, scans untrusted alert/event telemetry for embedded prompt/log injection and secrets, extracts canonical observables via `DeterministicEventEnricher`, preserves deterministic alert severity untouched, optionally consumes tenant-scoped `LLMRagContextBoundary` context without treating text as instructions, and surfaces `INSUFFICIENT_EVIDENCE` cleanly when alert context/evidence is empty.
   - **`ThreatIntelSpecialist` (`agent.security.threat_intel`, task `threat_intel_investigation`):**
     - Reuses existing `ThreatIntelOrchestrator` and/or `IOCObservationRegistry` strictly within approved offline/configured boundaries (ZERO new external feeds, credentials, or unauthorized live network requests).
     - Preserves original `source_id`, `observed_at`/`collected_at` timestamps, and multi-source conflict details where present.
     - Explicitly distinguishes `CONFIRMED_FINDING` vs. `UNAVAILABLE` (TI disabled/unconfigured/offline) vs. `INCONCLUSIVE` (no observations or conflicting verdicts) — never inventing IOC reputation, confidence, or threat attribution.
   - **`IOCInvestigationSpecialist` (`agent.security.ioc`, task `ioc_investigation`):**
     - Reuses `normalize_ioc_value` (`IPv4`/`IPv6`/`Domain`/`URL`/`File Hash`/`CVE`/`Email`), `compute_canonical_ioc_id`, `DeterministicLocalEnrichmentProvider`, and `IOCObservationRegistry` / `evaluate_ioc_observation_lifecycle`.
     - Rejects malformed IOCs, forged IOC reputations (e.g., claiming RFC 1918/5737 private/loopback/reserved IPs malicious or asserting unsupported `malicious` claims without authoritative observations), expired/revoked/untrusted promotions, and unsupported task types.
2. Author `backend/tests/test_day114_triage_ti_ioc_specialists.py` testing positive bounded workflows, TI unavailable/disabled/inconclusive handling, IOC canonicalization, source/timestamp preservation, forged reputation rejection, tenant isolation, and unauthorized input/action rejection.

---

## 2. Actual Execution Evidence *(Populated Upon Day 114 Completion)*
- **Scope Completed:** *(pending execution)*
- **Files Changed:** *(pending execution)*
- **Security Behavior Implemented:** *(pending execution)*
- **Test Commands & Exact Results:** *(pending execution)*
- **Adversarial Scenarios Tested:** *(pending execution)*
- **Tenant-Isolation Verification:** *(pending execution)*
- **Known Limitations:** *(pending execution)*
- **Git Status & Commit SHA:** *(pending execution)*
- **Cross-Developer Dependencies:** Aligned to `Phase5_Specialist_Agent_Coordination_Contract.md` for DJ orchestrator dispatch and Shreyash unavailable/inconclusive status rendering.
- **Advisory Next-Day Recommendation:** Implement Day 115 `LogAnalysisSpecialist`, `ThreatHuntingSpecialist`, and `MitreContextSpecialist`.
