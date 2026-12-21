# AutoSOC — DJ Phase 4 Remediation Plan

- **Owner:** DJ (Backend, AI Runtime, RAG Budget, Telemetry, Staging Activation & Integration)
- **Branch:** `feature/dj/phase4-remediation` (from `9028a51`, isolated worktree `autosoc-wt-p4`)
- **Workday Execution Note:** Executed within the approved central remediation cycle prior to the next development batch; does not alter Week 14 day numbering or original 36-week roadmap.

## Ordered Tasks & Dependencies

1. Add `LLM_PROVISIONAL_ROUTES_ENABLED: bool = False` and `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE: float = 3.5` in `backend/app/core/config.py` with strict validators and production fail-closed guard (`APP_ENV == "production"` rejects `LLM_PROVISIONAL_ROUTES_ENABLED=True`).
2. Add `should_mount_provisional_llm_routes(settings_obj)` in `backend/app/api/v1/endpoints/llm.py`, wire conditional mounting in `backend/main.py` (`44` default paths vs `46` staging paths), and wire `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE` into `LLMRagContextBoundary`.
3. Implement `GAP-D92-02` non-blocking `assess_prompt_security()` pre-inference telemetry hook inside `generate_provisional_structured_output()` (zero raw prompt text or secrets logged; exception-isolated so telemetry failure never bypasses deterministic gates).
4. Add secret-free staging env template `backend/.env.staging.example` using installed models only (`all-minilm:latest` 384d, `llama3.2:1b`).
5. Measure `CAL-92-01` token calibration (`3.5` vs `3.0` chars/tok on live `llama3.2:1b` across prose, JSON-heavy RAG, and UTF-8 payloads) and document `ENV-35-01` host-consumer race forensics (zero DB deletions).
6. Add `backend/tests/test_phase4_dj_remediation.py`.
