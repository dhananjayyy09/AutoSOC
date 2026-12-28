# AutoSOC — Day 115 Implementation Plan & Report (Pranjal)
## Phase 5 · Week 17 · Log Analysis, Threat Hunting & MITRE Context

- **Developer:** Pranjal
- **Branch:** `feature/pranjal/day113-116`
- **Status:** `PLANNED` *(created prior to implementation per Section 8)*

---

## 1. Planned Scope & Security Requirements
1. Implement `backend/app/agents/specialists/log_hunt_mitre.py` adhering strictly to `SecuritySpecialistProtocol` (`contracts.py`):
   - **`LogAnalysisSpecialist` (`agent.security.log_analysis`, task `log_analysis`):**
     - Reuses normalized event (`NormalizedSecurityEvent` field contract) and deterministic detection (`DetectionResult` / `DetectionStatusEnum`) structures.
     - Enforces bounded event/query caps (`max_events <= 200`, allowlisted filter fields, finite timestamps, tenant match check on every event/detection).
     - Scans log fields (`command_line`, `message`, `process`, `host`, `summary`) for embedded log/prompt injection, Bidi/control chars, and secrets without executing or trusting embedded instructions.
     - Explicitly separates factual **Observed Events** (`ObservedEventRecord`) from analytical **Suspected Behaviors** (`SuspectedBehaviorHypothesis`), requiring every suspected behavior to reference only evidence IDs actually observed in the task input.
   - **`ThreatHuntingSpecialist` (`agent.security.threat_hunting`, task `threat_hunting`):**
     - Executes bounded hypothesis-driven correlation over approved normalized events, detections, and optional tenant-scoped RAG/MITRE knowledge using explicit bounded `BoundedHuntQuery`.
     - Rejects unsupported correlations (hypotheses referencing unprovided event/chunk IDs or unvalidated MITRE IDs), flags conflicting/incomplete evidence honestly, and surfaces `INSUFFICIENT_EVIDENCE` on empty inputs without fabricating findings.
   - **`MitreContextSpecialist` (`agent.security.mitre_context`, task `mitre_context_retrieval`):**
     - Reuses authoritative offline `MitreAttackKnowledgeBase` (`14` Enterprise tactics, `64` curated techniques) and canonical `normalize_mitre_technique_id` / `normalize_mitre_tactic_id` validators, plus optional tenant-scoped `mitre_attack` RAG context.
     - Rejects fabricated (`T9999`, `T1059.999`), malformed, or revoked technique identifiers fail-closed and ensures every returned MITRE context entry maps strictly to validated catalog entries and available task evidence.
2. Strictly exclude Phase 6 explainability chains, evidence-provenance graph infrastructure, SHAP, Neo4j, or attack graphs.
3. Author `backend/tests/test_day115_log_hunt_mitre_specialists.py` testing bounded queries, observed-vs-suspected separation, MITRE catalog validation, empty/incomplete/conflicting/malicious telemetry, tenant isolation, and evidence allowlist enforcement.

---

## 2. Actual Execution Evidence *(Populated Upon Day 115 Completion)*
- **Scope Completed:** *(pending execution)*
- **Files Changed:** *(pending execution)*
- **Security Behavior Implemented:** *(pending execution)*
- **Test Commands & Exact Results:** *(pending execution)*
- **Adversarial Scenarios Tested:** *(pending execution)*
- **Tenant-Isolation Verification:** *(pending execution)*
- **Known Limitations:** *(pending execution)*
- **Git Status & Commit SHA:** *(pending execution)*
- **Cross-Developer Dependencies:** Ready for DJ's orchestrator registry dispatch across all 6 specialist agents.
- **Advisory Next-Day Recommendation:** Execute Day 116 10-scenario adversarial & cross-agent security validation matrix plus Phase 3–4 security regression.
