# AutoSOC — Central Phase 4 Remediation Execution Plan

- **Mode:** Coordinated central execution across DJ, Pranjal, and Shreyash *(before the next planned development batch; does not redefine project-day numbering or the immutable 36-week / 11-phase roadmap)*
- **Starting Baseline:** `integration/day92-95 @ 9028a51806eb0b74def0394c3c76f4014df6eae4` (common baseline `origin/develop @ f8f5c563810beb4f1f810b01cfeba59a1fa5fb95`)
- **Authorization Scope:** Controlled staging AI activation only (`LLM_ENABLED=True`, `KNOWLEDGE_RAG_ENABLED=True`, `LLM_PROVISIONAL_ROUTES_ENABLED=True` strictly in isolated staging env). Production defaults remain disabled; `EXPERIMENTAL_CITATION_ALIAS_ENABLED` remains `False`; zero new SQL migrations; zero autonomous actions; zero OpenAI; zero Phase 5+ work; zero `llama3.2:latest` pull; zero commits/pushes to `develop`/`main`; existing 6 uncommitted central reconciliation changes on `integration/day92-95` preserved untouched.

## Ordered Execution & Dependencies

1. **DJ (`feature/dj/phase4-remediation`):** Staging feature-flag gating (`LLM_PROVISIONAL_ROUTES_ENABLED=False` default, blocked when `APP_ENV=production`), `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE` calibration config (`CAL-92-01`), `GAP-D92-02` non-blocking `assess_prompt_security()` telemetry hook on `/generate-structured`, staging env template (`backend/.env.staging.example`), `ENV-35-01` host-consumer race forensics, and `backend/tests/test_phase4_dj_remediation.py`.
2. **Pranjal (`feature/pranjal/phase4-remediation`):** Shared strict alias validator `validate_strict_evidence_alias_token()` documenting `DIV-92-01` delta (both alias modules remain non-default), 13-category security + `GAP-D92-02` + rate-limit + tenant-isolation + malformed structured output + live `llama3.2:1b` adversarial tests (`backend/tests/test_phase4_pranjal_remediation.py`).
3. **Shreyash (`feature/shreyash/phase4-remediation`):** Safe read-only Alert/Incident -> AI Foundation context handoff (`buildAiFoundationHref` / `parseAiFoundationHandoffParams` in `frontend/src/navigation/phase3-navigation.ts`), links in `alert-detail-panel.tsx` and `incident-detail-panel.tsx`, handoff banner & tenant-switch reset + `429 Retry-After` handling in AI Foundation panels, and `frontend/src/__tests__/phase4-shreyash-remediation.test.tsx`.
4. **Central Verification (`integration/phase4-remediation` in isolated worktree):** Merge all 3 branches (`--no-ff`), apply non-destructive copy of the 6 uncommitted central reconciliation changes (never committing them without separate PO authorization), run live unintercepted staging E2E on `:18000` / `:13000` (separate from host `:8000` / `:3000`) with temporary Qdrant collection + real `all-minilm:latest` & `llama3.2:1b`, run backend & frontend regression, audit governance, and publish `Phase4_Central_Remediation_Report.md`.

## Owner Plans

- `docs/development/plans/remediation/Phase4_DJ_Remediation_Plan.md`
- `docs/development/plans/remediation/Phase4_Pranjal_Remediation_Plan.md`
- `docs/development/plans/remediation/Phase4_Shreyash_Remediation_Plan.md`

## Risks & Blockers

- `ENV-89-01`: `llama3.2:latest` absent on central host (`6` `BLOCKED` skips retained honestly; zero unapproved pulls).
- `ENV-35-01`: Existing host `uvicorn` (`PID 18064` on `:8000`) runs `KafkaIngestionBridge` concurrently with `autosoc.raw.*`; staging uses `:18000` with `KAFKA_CONSUMER_ENABLED=false`. Do not kill host `:8000`/`:3000` or mutate `autosoc_db`.
- `RISK-P4-01`: Small model (`llama3.2:1b`) citation omission / `[E1]`-as-MITRE confusion; deterministic gate remains un-weakened and aliases remain disabled.
- `SCH-71-01`: Legacy Phase 2 native SQL `tenant_id` columns remain gated on separate DDL approval.
