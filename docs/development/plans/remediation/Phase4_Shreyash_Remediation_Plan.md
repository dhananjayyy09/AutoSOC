# AutoSOC — Shreyash Phase 4 Remediation Plan

- **Owner:** Shreyash (Frontend, API Contracts, Live AI Foundation Dashboard, Read-Only Context Handoff, Accessibility & Responsive QA)
- **Branch:** `feature/shreyash/phase4-remediation` (from `9028a51`, isolated worktree `autosoc-wt-p4`)
- **Workday Execution Note:** Executed within the approved central remediation cycle; does not alter Week 14 day numbering or original 36-week roadmap.

## Ordered Tasks & Dependencies

1. Add `AiFoundationHandoffContext`, `buildAiFoundationHref()`, and `parseAiFoundationHandoffParams()` in `frontend/src/navigation/phase3-navigation.ts` (bounded IDs only; drops raw logs, payloads, prompts, `tenant_id`, tokens, and secrets).
2. Add read-only **`Investigate in AI Foundation (Advisory)`** links in `alert-detail-panel.tsx` and `incident-detail-panel.tsx`.
3. Update `ai-foundation-dashboard.tsx`, `rag-context-panel.tsx`, and `ai-foundation/page.tsx` (`<Suspense>`) to display the read-only handoff banner, pre-seed a bounded query hint without auto-firing generation, and clear handoff/panel state cleanly on logout/tenant switch via keyed panel remounts.
4. Add `frontend/src/__tests__/phase4-shreyash-remediation.test.tsx`.
5. Run `npx tsc --noEmit`, `npm run lint`, Jest, `npm run build`, and live unintercepted staging Edge CDP E2E against `:13000` -> `:18000`.
