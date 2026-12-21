# AutoSOC — Pranjal Phase 4 Remediation Plan

- **Owner:** Pranjal (Cybersecurity, Threat Model, Alias Security, Adversarial & Tenant Validation)
- **Branch:** `feature/pranjal/phase4-remediation` (from `9028a51`, isolated worktree `autosoc-wt-p4`)
- **Workday Execution Note:** Executed within the approved central remediation cycle; does not alter Week 14 day numbering or original 36-week roadmap.

## Ordered Tasks & Dependencies

1. Add `validate_strict_evidence_alias_token(token: Any)` to `backend/app/llm/security_evaluation.py` and reuse it inside `_resolve_ref_list()` (preserving exact strict `^\[E([1-9][0-9]{0,2})\]$` validation; keeping both alias modules non-default).
2. Add `backend/tests/test_phase4_pranjal_remediation.py` covering `DIV-92-01` dual-module matrix, malformed structured outputs, `0/6` benign multilingual FP controls, tenant isolation across retrieval/context/evidence resolution/HTTP headers, and live `llama3.2:1b` adversarial probes (raw model behavior vs final deterministic AutoSOC gate).
3. Run tests, write `docs/security/integration/Phase4_Pranjal_Remediation_Report.md`, commit & push strictly owned files to `origin/feature/pranjal/phase4-remediation`.
