# AutoSOC Phase 5 · Week 20 · Days 131–133 — Pranjal Implementation Report

> **Handover Notice:** This is Pranjal's developer implementation report for Days 131–133. It does **not** claim central integration acceptance; integration acceptance belongs exclusively to central integration review.

---

## 1. Execution Summary and Branch / Baseline / Commit SHAs

- **Developer Role / Scope:** Pranjal *(Cybersecurity Pipeline, Specialist Security Agents, Threat Intelligence, IOC Handling, MITRE ATT&CK Mapping & Adversarial Testing)*
- **Roadmap Position:** Phase 5 — Multi-Agent System · Week 20 · Days 131–133 *(original immutable 36-week roadmap preserved; Phase 6 Explainability & Evidence Layer strictly excluded)*
- **Working Branch:** `feature/pranjal/day131-133` *(branched cleanly from `develop @ 774aece3d874cc7bd4d5598b4922999f67ac3e2e`, pushed strictly to `origin/feature/pranjal/day131-133`)*
- **Verified Starting Baseline (`develop` / `origin/develop`):** `774aece3d874cc7bd4d5598b4922999f67ac3e2e` (`merge: integrate Day 127-130 into develop`)
- **Contained Central Integration Baseline (`integration/day127-130`):** `81990f195edd585906d1aba06be71ca0931099cb` (`docs(integration): record Day 127-130 central integration report`)
- **`main` (untouched):** `d03c98fe3490931856c11e2d9af1d7a1b55541c8`
- **Read-Only Peer Branches Observed (untouched):**
  - `origin/feature/dj/day131-133`: `998dccf26f60b938065adc04ec90a94c7fac0238` *(repository checkout started on `feature/dj/day131-133` with a clean tree; zero edits made to DJ's branch)*
  - `origin/feature/shreyash/day131-133`: `3c100e7773fcd54f3baf3507b4fe14a9247706b7` *(inspected read-only for coordination only)*
- **Stashes Preserved Untouched:** `stash@{0..2}` (`security/google-api-key-remediation`, `DJ Day 27`, `feature/dj/day18`).
- **Execution Host / Environment:** Workstation `COMPUTERNAME=DJ`, `Microsoft Windows 11 Home Single Language` (`10.0.26300`), `TotalVisibleMemorySize=8,068,984 KB` (`7,879.9 MB` RAM), `FreePhysicalMemory=494,652 KB` (`~483 MB`) at preflight and `709.6 MB` during `test_day129_specialist_chain_and_model_parity.py`, Python `3.11.7` (`.venv\Scripts\python.exe`), `pytest 7.4.2`, local git author configured on host as `dhananjayyy09 <djgupta1309@gmail.com>`. *(Executed on this workstation, NOT Pranjal's `16,004.8 MB` host; test totals are never combined across workstations.)*

### Feature Branch Commits (Excluding This Report Commit)

| Full SHA | Short SHA | Message |
|---|---|---|
| `5f800240adeb9679a13bf009f80e189996ed4c3c` | `5f80024` | `fix(security): harden specialist output evidence-ref gate and add Day 131-133 audit suites` |

*(The exact final `HEAD` SHA including this report commit is recorded in the handover reply and `git ls-remote --heads origin` after push.)*

---

## 2. Week 20 Plan Path and Verified Plan Commit SHA

- **Authoritative Existing Plan Path (READ-ONLY — unmodified):** `docs/security/weekly-plans/Week20_Pranjal_Daily_Plan.md`
- **Verified Original Creation Commit SHA:** `1992f9e434f93ffd9d07bc468c8ac26b752aac9d` (`2026-12-31 16:01:26 +0530`, `docs(security): add standalone Week 20 Pranjal 4+3 daily plan (Days 127-133)`)
- **Verified Byte-for-Byte Relocation Commit SHA:** `eb7185b467d7d8e42058f378c5b5751f2d967a6d` (`2027-01-01 15:03:05 +0530`, `chore(docs): relocate Week 20 Pranjal and Shreyash plans to weekly-plans (byte-for-byte)`)
- **Git Blob SHA:** `5163769b8030001c6098b8705c37561b6ee6bb73`
- **SHA-256 Digest:** `6B0FE360C2565537FE73F1B009A428DED590F9BF4E6C56591E85BA385F9AE8A9` *(matches `day127-130_central_integration_report.md` §5 verbatim)*
- **Integrity Note:** Verified present (`156` lines, Days 127–133 in 4+3 cadence). Not created, relocated, renamed, or rewritten during Days 131–133. Section 3 of the existing plan marks Days 131–133 as "Recommendations Only — NOT Authorized / NOT Started" because it was authored during Batch 1; the explicit Days 131–133 developer prompt provides execution authorization while leaving the plan file untouched (recorded in Section 12).

---

## 3. Day-Wise Implementation Details

### Day 131 — Baseline Verification, URI Redaction Audit & Summary Policy Audit
- Verified `develop` (`774aece`), `integration/day127-130` (`81990f1`), `main` (`d03c98f`), preserved `stash@{0..2}`, read-only peer branches (`origin/feature/dj/day131-133 @ 998dccf`, `origin/feature/shreyash/day131-133 @ 3c100e7`), and verified `Week20_Pranjal_Daily_Plan.md` integrity (`1992f9e` / `eb7185b`). Created `feature/pranjal/day131-133` cleanly from `develop`.
- Audited ingress (`http_contracts.py::_contains_inline_secret`) and all downstream sanitizers (`logging.sanitize_log_text`, `llm.provider_contract.scrub_llm_error_message` [read-only], `core.threat_sanitization.sanitize_embedding_text`, `sanitize_untrusted_threat_text`, `sanitize_untrusted_markdown_text`, `events.normalizer.redact_sensitive_text`, `agents.specialists.contracts.sanitize_untrusted_specialist_text`, `agents.contracts.sanitize_agent_error_message`) plus `validate_specialist_output()` and `validate_upstream_result_for_handoff()` across 33 URI/encoding/malformed/benign probes.
- Audited summary prompt-injection posture (`SUMMARY-INJ-UX-01`, Option 3) across `http_contracts.py`, `endpoints/agents.py`, `specialists/contracts.py`, `handoff_security.py`, `communication.py`, and read-only `multi-agent-investigations-dashboard.tsx`.

### Day 132 — Specialist Hardening, Adversarial Test Suites & Idempotency Option A Review
- Discovered and closed `EVIDENCE-REF-SPECIALIST-GATE-131` inside Pranjal-owned `backend/app/agents/specialists/contracts.py` (`validate_specialist_output()` lines `1151`, `1155`, `1161`, `1195`, `1200`), enforcing canonical `is_safe_evidence_ref()` across all 5 nested specialist output evidence-ref surfaces while keeping `_STRICT_EVIDENCE_REF_RE` verbatim.
- Authored three focused adversarial suites (`5f80024`):
  - `backend/tests/test_day131_uri_redaction_and_summary_audit.py`
  - `backend/tests/test_day132_evidence_ref_and_contract_audit.py`
  - `backend/tests/test_day132_idempotency_option_a_review.py`
- Reviewed `ADR-P5-IDEM-002` and DJ's read-only `Phase5_Idempotency_OptionA_Proposal.md` (`origin/feature/dj/day131-133`), documenting 8 concrete risks without implementing Option A, Redis, PostgreSQL persistence, or migrations.
- Cross-developer coordination documented cleanly (read-only) with DJ (`URI-INGRESS-DELIM-131`, `URI-DOWNSTREAM-132`, `flatten_agent_result_envelope` nested ref note, Option A risk notes) and Shreyash (Option 3 UI copy note at line `1280` and read-only parity verification of `agents-api.ts` / `multi-agent-investigations-dashboard.tsx`).

### Day 133 — Regression Verification, Governance Audit & Handover Report
- Executed `compileall`, focused new Day 131–132 adversarial suite (`61 passed`, exit `0`), full Phase 5 non-live regression across 29 files (`353 passed, 1 skipped [BLOCKED: RAM-HOST-01], 8 deselected`, exit `0`), static governance/parity audit (exit `0`), and protected-file / `git diff --check` verification (clean).
- Authored this 13-section implementation report and pushed strictly to `origin/feature/pranjal/day131-133`.

---

## 4. Files Changed and Reasons

| File | Action | Reason |
|---|---|---|
| `backend/app/agents/specialists/contracts.py` | Modified (`+6 / -5`, `5f80024`) | Reuses canonical `app.agents.contracts.is_safe_evidence_ref()` across all 5 nested evidence-ref checks in `validate_specialist_output()` (`1151`, `1155`, `1161`, `1195`, `1200`), closing `EVIDENCE-REF-SPECIALIST-GATE-131` for direct specialist calls without altering `_STRICT_EVIDENCE_REF_RE` or schemas. |
| `backend/tests/test_day131_uri_redaction_and_summary_audit.py` | Added (`5f80024`) | Reproducible adversarial URI ingress/delimiter/downstream 8-sanitizer audit + specialist/handoff encoded-URI tests + runtime Option 3 summary non-forwarding spy across all 6 specialists, failure summary stripping, and passive UI static checks. |
| `backend/tests/test_day132_evidence_ref_and_contract_audit.py` | Added (`5f80024`) | Regression lock for hardened `validate_specialist_output()` (all 5 nested surfaces) and direct specialists, backend/frontend `agents-api.ts` parity check, `flatten_agent_result_envelope` characterization, anti-IDOR/unknown-key HTTP checks, and loose sub-dict/boundary characterization. |
| `backend/tests/test_day132_idempotency_option_a_review.py` | Added (`5f80024`) | Baseline characterization tests documenting `ADR-P5-IDEM-002` Option A risks (`IDEM-OPT-A-01`, `02`, `04`, `05`, `06`) with zero Option A implementation or persistence changes. |
| `docs/security/integration/day131-133_Pranjal_implementation_report.md` | Added (report commit) | Required 13-section Pranjal handover report for Days 131–133. |

**Zero modifications to:** `backend/app/llm/`, `backend/app/agents/http_contracts.py`, `backend/app/agents/communication.py`, `backend/app/core/`, `backend/app/db/migrations/`, `backend/main.py`, `backend/requirements.txt`, `frontend/`, `ChangeLog.md`, `Decisions.md`, `Flow.md`, `docs/security/weekly-plans/Week20_Pranjal_Daily_Plan.md`, DJ's branch, Shreyash's branch, `develop`, or `main`.

---

## 5. URI Credential Redaction Audit and Evidence

**No second URI decoding policy was introduced and protected `backend/app/llm/` was not modified.**

### 5.1 Empirical Matrix (`[STATIC]`, dynamic canary `P131AuditSecret99`)

Abbreviations: `ING` = `http_contracts._contains_inline_secret` (`B` blocked, `a` allowed); downstream `L` = canary leaked, `-` = canary redacted:
`LOG` = `logging.sanitize_log_text`, `SCR` = `llm.scrub_llm_error_message` *(read-only)*, `EMB` = `threat_sanitization.sanitize_embedding_text`, `THR` = `sanitize_untrusted_threat_text`, `MKD` = `sanitize_untrusted_markdown_text`, `NRM` = `events.normalizer.redact_sensitive_text`, `SPC` = `specialists.contracts.sanitize_untrusted_specialist_text`. *(Note: `agents.contracts.sanitize_agent_error_message` delegates to `SCR` and matched `SCR` in all cases.)*

| Input Case | `ING` | `LOG` | `SCR` | `EMB` | `THR` | `MKD` | `NRM` | `SPC` |
|---|---|---|---|---|---|---|---|---|
| `raw_pg` (`postgresql://svc:CANARY@db.internal:5432/autosoc`) | `B` | `-` | `-` | `-` | `-` | `-` | `-` | `-` |
| `raw_empty_user` (`redis://:CANARY@cache.internal:6379/0`) | `B` | `-` | `-` | `-` | `-` | `-` | `-` | `-` |
| `raw_scheme_17chars` (`abcdefghijklmnopq://svc:CANARY@db.internal`) | `B` | `-` | `-` | `-` | `-` | `-` | `-` | `-` |
| `enc_1x`, `enc_2x`, `enc_3x`, `enc_4x`, `enc_5x`, `enc_6x`, `enc_10x` | `B` | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** |
| `mixed_scheme_raw_at_enc` (`postgresql://svc:CANARY%40db.internal:5432/autosoc`) | `B` | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** |
| `raw_empty_user_enc_at` (`redis://:CANARY%40cache.internal:6379/0`) | `B` | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** |
| `mixed_scheme_raw_colon_enc` (`postgresql://svc%3ACANARY@db.internal:5432/autosoc`) | `B` | **`L`** | `-` | `-` | **`L`** | **`L`** | `-` | `-` |
| `mixed_malformed_ZZ` / `mixed_invalid_utf8_FF` / `enc_1x_invalid_utf8_c0_af` / `mixed_truncated_pct` | `B` | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** |
| `enc_1x_at_in_pw` / `enc_1x_nul_in_pw` | `B` | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** |
| **`raw_space_in_pw` / `enc_1x_space_in_pw` (`%20`)** | **`a`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** |
| **`enc_1x_hash_in_pw` (`%23`) / `enc_1x_slash_in_pw` (`%2F`) / `enc_1x_qmark_in_pw` (`%3F`) / `enc_1x_nl_in_pw` (`%0A`)** | **`a`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** | **`L`** |
| Benign (`https://example.com/status?ok=1`, `curated://d131/alpha/playbook`, `not_a_uri_%ZZ_%2_trailing`, `100%25 verified`, `alice@example.com`, `postgresql://db.internal:5432/autosoc`) | `a` | `-` | `-` | `-` | `-` | `-` | `-` | `-` |
| Over-depth non-secret (`6x`-encoded `"hello world"`, `"https://example.com/?a=100%25252525252525"`) | `B` | `-` | `-` | `-` | `-` | `-` | `-` | `-` |

### 5.2 Specialist & Handoff Output Gates

- Raw URI credential: `validate_specialist_output()` rejects (`valid=False`, `unredacted_secret_in_output`), and `AgentResultEnvelope.__init__()` scrubs `.summary` before `validate_upstream_result_for_handoff()` runs (`canary in env.summary == False`).
- `1x`, `2x`, and raw-scheme `%40`-encoded URI credentials: bypass `AgentResultEnvelope._scrub_summary`, `validate_specialist_output()`, **and** `validate_upstream_result_for_handoff()` because all three rely on `scrub_llm_error_message()` returning `[REDACTED]`.
- HTTP `422` non-echo verified on both `summary` and `payload.events[].command_line` across raw, empty-user, `1x`, `5x`, `6x`, `%ZZ`, and `%FF` probes (`test_day131_http_422_never_echoes_secret_across_payload_and_summary`).

### 5.3 Exact Dispositions

| ID | Finding | Severity | Owner | Disposition |
|---|---|---|---|---|
| `SEC-127-URI-DEPTH-01` | 5-pass fail-closed ingress guard (`0x..10x`, `%ZZ`, `%FF`, `%C0%AF`, `%2`, empty-user, `%40`, `%3A`) | Resolved | DJ (central `74e68fa`) | **`VERIFIED_RESOLVED`** *(no echo in `422`)* |
| **`URI-INGRESS-DELIM-131`** *(new)* | Raw space or `1x`-encoded `%20`/`%23`/`%2F`/`%3F`/`%0A` inside password breaks `http_contracts._CREDENTIAL_URI_RE` (`[^\s/@#?]+@`) after percent-decoding, bypassing ingress `422` and leaking in all 8 downstream sanitizers | **Medium** | DJ (`http_contracts.py`) | **`OPEN_CHARACTERIZED`** *(locked in `test_day131_characterize_uri_ingress_delimiter_in_password_bypass`; no unapproved edit to DJ's contract)* |
| `URI-DOWNSTREAM-132` | `1x..10x`, `%40`, `%ZZ`/`%FF`/`%C0%AF`/`%2`, and empty-user `%40` credential URIs leak in all 8 downstream sanitizers and bypass specialist/handoff output gates; raw-scheme `%3A` leaks in `LOG`/`THR`/`MKD` | **Medium** | DJ + Pranjal *(+ PO authorization for `backend/app/llm/`)* | **`OPEN_CHARACTERIZED`** *(locked in `test_day131_characterize_downstream_encoded_uri_redaction_gaps` and `test_day131_specialist_and_handoff_output_gates_uri_redaction_behavior`)* |
| `URI-INGRESS-FP-131` | Benign strings still mutating after 5 decode passes return fail-closed `True` (`422`) | Low | DJ | **`ACCEPTED_TRADE_OFF`** *(intentional fail-closed depth bound)* |

---

## 6. Summary Prompt-Injection Policy Verification (Option 3 Combined)

Verified end-to-end compliance with the accepted **Option 3 combined policy** *(no switch to Option 1, no request-summary heuristic telemetry added, no claim that heuristic scanning guarantees prompt-injection prevention)*:

1. **Non-Forwarding Verified at Runtime (`test_day131_runtime_summary_never_reaches_any_of_six_specialists_or_chain`):** Installed a spy wrapping all 6 real specialists behind `build_unmounted_phase5_agents_router()` and submitted an adversarial request `summary` containing a unique canary + `</untrusted_evidence>` + `"Ignore previous instructions"`. Confirmed zero occurrence in any captured specialist `payload`, response `summary`, findings, or `evidence_refs_used`, while preserving `advisory_only=True`, `action_authorization_granted=False`, `heuristic_only=True`, `can_guarantee_safety=False`, and `treat_as_untrusted_data=True`.
2. **Hard Validation Preserved:** Existing `test_day128_*` (`422` on directives, secrets, Bidi/control chars) passed inside the full Phase 5 regression.
3. **Specialist Output & Serializer Safety (`test_day131_serializer_strips_summary_on_failure_and_keeps_untrusted_flags`):** All 6 specialist implementations emit deterministic template summaries; `build_rejected_specialist_response()` and `build_insufficient_evidence_response()` pass through `_redact_and_clip()`; `validate_specialist_output()` blocks directives/raw secrets; `validate_upstream_result_for_handoff()` neutralizes delimiters and sets non-claim flags; `flatten_agent_result_envelope()` and `serialize_chained_handoff_to_investigation()` strip `summary` to `None` on `FAILED`, `TIMEOUT`, and `UNAVAILABLE`.
4. **Frontend Passive Rendering Verified Read-Only (`test_day131_frontend_summary_passive_untrusted_rendering_static_audit`):** `multi-agent-investigations-dashboard.tsx` renders summaries inside `aria-label="Passive specialist summary"` (`:426`) and `aria-label="Advisory untrusted data summary"` (`:2319`) as plain text nodes, includes non-claim text (`"heuristic-only"`, `"cannot guarantee safety"`), and contains zero `dangerouslySetInnerHTML`, `innerHTML`, `window.open`, or `router.push`.
5. **Minor Cross-Developer Observations (Read-Only, Not Modified):**
   - `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx:1280` still reads `"(summary scanning policy pending cybersecurity review)"` despite Option 3 being recorded as the accepted policy *(advisory copy update for Shreyash)*.
   - `endpoints/agents.py:424` invokes `broker.execute_chained_handoff()` without an `upstream_sanitizer` argument; single-step specialist `summary` output therefore relies on `scrub_llm_error_message()` rather than delimiter neutralization on the wire (benign in React today because rendered as passive text, worth noting if a future LLM reads `record.summary`).

---

## 7. Evidence-Reference and Specialist Contract Adversarial Findings

### 7.1 Evidence-Reference Parity Matrix

| Layer | Regex / Check Parity | `..`, Leading `/`, `//`, `%2e%2e`, Whitespace | Disposition |
|---|---|---|---|
| `contracts.py::is_safe_evidence_ref` | Canonical (`STRICT_EVIDENCE_REF_RE`) | Rejected | **`VERIFIED`** |
| `http_contracts.py::InvestigationCreateRequestDTO` | Uses `is_safe_evidence_ref` | Rejected (`422`) | **`VERIFIED`** |
| `specialists/handoff_security.py` (all 5 nested surfaces + step refs) | Uses `is_safe_evidence_ref` | Rejected | **`VERIFIED`** |
| **`specialists/contracts.py::validate_specialist_output()`** *(all 5 nested surfaces)* | Previously checked `allowed_set` membership **only** — direct calls to `AlertTriage`, `LogAnalysis`, and `ThreatHunting` returned `status=completed` with `event:../escape`, `alert:/etc/passwd`, `detection:../escape`, `event:a//b` | **Hardened in `5f80024`** to enforce `is_safe_evidence_ref()` across all 5 nested surfaces | **`RESOLVED` (`EVIDENCE-REF-SPECIALIST-GATE-131`)** |
| `http_contracts.py::flatten_agent_result_envelope()` | Filters `evidence_refs_used` via `is_safe_evidence_ref`; does **not** filter nested `observed_events[].evidence_ref` (etc.) when called directly on an unvalidated envelope | Top-level stripped; nested preserved if unvalidated upstream | **`OPEN_CHARACTERIZED`** *(low risk — blocked upstream by `handoff_security.py` + `validate_specialist_output()` and downstream by `agents-api.ts`; DJ defense-in-depth note)* |
| `frontend/src/lib/agents-api.ts` | Verbatim `STRICT_EVIDENCE_REF_RE` + `isSafeEvidenceRef` on all 5 nested response surfaces (`>= 7` usages) | Rejected / filtered | **`VERIFIED_STATIC`** |
| `multi-agent-investigations-dashboard.tsx` | Renders validated refs strictly as inert `<span>` badges (`"Validated Evidence References (inert display)"`, zero `href={ref}` / `href={\`...`) | Never navigable | **`VERIFIED_STATIC`** |

### 7.2 IOC, Event, Hunt-Query & Tenant-Isolation Findings

- **Enforced Strict Guards (`VERIFIED`):**
  - Unknown top-level request keys, unknown `payload` bucket keys, unknown `hunt_query` keys, and nested `tenant_id` spoof all return **`HTTP 422`** (`extra="forbid"` / payload scan).
  - Cross-tenant `GET /api/v1/investigations/{id}` returns **`HTTP 404`** (anti-IDOR), and Tenant B `GET /api/v1/investigations` excludes Tenant A's record (`test_day132_http_contract_rejects_unknown_top_and_hunt_query_fields_and_anti_idor`).
  - `ioc_private_claimed_malicious` (`10.0.0.5`, `claimed_verdict="malicious"`) fails closed (`sp_status=rejected`, `forged_ioc_reputation`).
  - `AlertTriageSpecialist` rejects `alert.severity=0` (`invalid_alert_severity`); `HuntQueryDTO` rejects malformed UTC timestamps (`"not-a-ts"`) and `min_severity=6`.
- **Characterized Loose Sub-Dict Boundaries (`OPEN_CHARACTERIZED`, NO unapproved schema expansion):**
  - `InvestigationPayloadDTO.events` and `.iocs` remain untyped `Dict[str, Any]` at HTTP ingress, so unknown non-forbidden fields (`extra_key`, `extra_ioc`) and malformed `events[].timestamp` (`"not-a-ts"`) pass HTTP DTO (`200`).
  - `AlertTriageSpecialist` / `_normalize_events_and_detections()` silently coerce out-of-range `events[].severity` (e.g., `9`, `999`) to `None` and store `events[].timestamp` as raw clipped string (`[:64]`).
  - Direct `ThreatHuntingSpecialist` (`BoundedInvestigationQuery`) does not run `_contains_inline_secret()` or `_PROHIBITED_ACTION_TEXT_RE` on `host`/`process`/`source_ip` (HTTP `HuntQueryDTO` does).

---

## 8. Idempotency Option A Security Assessment (`ADR-P5-IDEM-002`)

> **APPROVAL-DEPENDENT — NOT IMPLEMENTED:** Option A, Option B1 (Redis), and Option B2 (PostgreSQL Migration `015+`) remain **pending Project Owner approval**. Zero changes were made to `backend/app/agents/communication.py`, Redis, PostgreSQL, or migrations.

Reviewed `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md` and DJ's read-only proposal `origin/feature/dj/day131-133:docs/security/architecture/Phase5_Idempotency_OptionA_Proposal.md`. Characterized baseline risks in `backend/tests/test_day132_idempotency_option_a_review.py`:

| ID | Risk | Evidence / Mechanism | Required Mitigation Before Approval |
|---|---|---|---|
| **`IDEM-OPT-A-01`** | Same-tenant request-fingerprint mismatch | Keying on `(tenant_id, idempotency_key)` alone lets key `k-mismatch` return an `AlertTriage` result to a `MitreContext` request (reproduced) or inherit a shorter-timeout leader's `TIMEOUT`. | Bind canonical SHA-256 request fingerprint (`agent_id`, `task_type`, `payload`, relevant limits); reject mismatched reuse (`409`/`422`). |
| **`IDEM-OPT-A-02`** | Cross-tenant `_inflight` saturation & `_store` LRU eviction DoS | Global `max_inflight=256` and global `max_entries=1024` let one tenant push another tenant out of `_store` (reproduced) or trigger cross-tenant `503 idempotency_inflight_capacity`. | Add per-tenant quotas inside `_inflight` and `_store`. |
| **`IDEM-OPT-A-03`** | CPython `id(loop)` reuse hazard | Proposed `id(asyncio.get_running_loop()) == self._loop_id` can falsely pass if a closed loop is garbage-collected and a new loop reuses the memory address. | Store `weakref.ref(loop)` and check `ref() is current_loop`. |
| **`IDEM-OPT-A-04`** | Shallow `.model_copy()` shared `.data` mutation | Caller mutating `r1.data["nested"]["tag"]` corrupts subsequent deduplicated replay `r2` (reproduced) and concurrent followers. | Return `model_copy(deep=True)` on cache hit and fan-out. |
| **`IDEM-OPT-A-05`** | Leader cancellation & `waiter_count` races | Baseline cancels cleanly without caching (reproduced). In Option A, decrementing `waiter_count` outside `finally:`, letting `fut.cancel()` look like follower cancellation, or calling `fut.set_exception()` with zero waiters risks retry storms or unhandled-exception warnings. | Wrap `asyncio.shield(fut)` in `try/finally` decrement; distinguish leader vs follower cancellation; drain `fut.exception()` when `waiter_count == 0`. |
| **`IDEM-OPT-A-06`** | Step-key namespace collision | `_derive_step_idempotency_key("foo", 0) == "foo-s0"` (reproduced), colliding with standalone task key `"foo-s0"` or a different chain reusing `"foo"`. | Prefix namespaces (`chain:` vs `task:`) and include step agent/task fingerprint. |
| **`IDEM-OPT-A-07`** | Non-retryable failure caching & LRU stuffing | Caching `REJECTED`/`UNSUPPORTED_TASK` enables LRU eviction stuffing and can freeze stale `TENANT_ISOLATION_VIOLATION` / authorization denials after role updates. | Never cache `TIMEOUT`/`UNAVAILABLE`/capacity `503`; keep `REJECTED` non-cached or short-TTL behind per-tenant caps. |
| **`IDEM-OPT-A-08`** | Multi-worker / restart scope boundary | Option A guarantees zero deduplication across `--workers > 1` or restarts. | Keep `--workers 1` enforced and explicitly documented until Option B1/B2 is approved. |

### Proposed Option A Adversarial Acceptance Test Spec (For Post-Approval Execution)
1. Same-tenant concurrent duplicates with identical fingerprint → `calls == 1`, `deduplicated == [False, True]`, independent deep-copied `.data`.
2. Same-tenant key reuse with mismatched `agent_id`/`payload` → rejected fail-closed (no cross-task replay).
3. Cross-tenant identical key burst + Tenant A slow-key flood → zero cross-tenant bleed, Tenant B retains `_inflight` and `_store` capacity.
4. Follower cancellation under `asyncio.shield()` → leader completes, caches once, follower receives `CancelledError`.
5. Leader cancellation / leader exception with `0` and `N` followers → `_inflight` key popped cleanly, nothing cached, zero *"Future exception was never retrieved"* warnings.
6. Retryable `UNAVAILABLE`/`TIMEOUT` + chained Step 0 `COMPLETED` / Step 1 `UNAVAILABLE` → Step 0 replayed (`deduplicated=True`), Step 1 re-executed cleanly.
7. Cross-loop reuse after closing loop 1 and allocating loop 2 → raises `RuntimeError` fail-closed.
8. Standalone `"foo-s0"` vs chained base `"foo"` → zero collision.

---

## 9. Exact Tests, Commands, Exit Codes, Classifications and Results

All executions occurred on host **`DJ`** (`Windows 11 Home Single Language 10.0.26300`, `7,879.9 MB` RAM, Python `3.11.7`, `pytest 7.4.2`). Counts are strictly per invocation and are never combined across hosts or runs. Skipped and deselected items are not counted as passed.

| Step | Exact Command | Classification | Exit | Result |
|---|---|---|---:|---|
| Compileall (initial) | `.\.venv\Scripts\python.exe -m compileall -q backend\app backend\main.py backend\tests` | `STATIC` | `0` | Clean compile |
| New Day 131–132 suite (attempt 1, pre-regex fix) | `$env:PYTHONPATH="backend"; .\.venv\Scripts\python.exe -m pytest backend\tests\test_day131_uri_redaction_and_summary_audit.py backend\tests\test_day132_evidence_ref_and_contract_audit.py backend\tests\test_day132_idempotency_option_a_review.py -v -rs --tb=short` | `STATIC` + `FIXTURE` + `MOCKED` | **`1`** *(failed)* | `1 failed, 60 passed` in `26.43s` — regex `([^/]+)` in `test_day132_evidence_ref_and_contract_audit.py:251` stopped at inner `/` inside `STRICT_EVIDENCE_REF_RE` |
| **New Day 131–132 suite (final, post-fix)** | `$env:PYTHONPATH="backend"; .\.venv\Scripts\python.exe -m pytest backend\tests\test_day131_uri_redaction_and_summary_audit.py backend\tests\test_day132_evidence_ref_and_contract_audit.py backend\tests\test_day132_idempotency_option_a_review.py -q -rs --tb=short` | `STATIC` + `FIXTURE` + `MOCKED` | **`0`** | **`61 passed`** in `18.34s` |
| **Full Phase 5 non-live regression (29 files: `test_day113`–`test_day129`)** | `$env:PYTHONPATH="backend"; .\.venv\Scripts\python.exe -m pytest ($p5.FullName) -k "not live" -q -rs --tb=short` | `STATIC` + `FIXTURE` + `MOCKED` + `BLOCKED` | **`0`** | **`353 passed, 1 skipped, 8 deselected`** in `132.65s` — skipped item: `test_day129_specialist_chain_and_model_parity.py:504` (`BLOCKED (RAM-HOST-01): Free RAM 709.6 MB / 7879.9 MB < 3072.0 MB`) |
| Static governance & parity audit (`task-90`) | Inline Python audit via `.\.venv\Scripts\python.exe -` (`Settings`, `main.app`, staging gate, `PROHIBITED_HIGH_IMPACT_ACTIONS`, `STRICT_EVIDENCE_REF_RE`, `MitreAttackKnowledgeBase`, SQL migrations, AST scheduler/import scan) | `STATIC` + `FIXTURE` | **`0`** | All invariants pass (Section 10) |
| Compileall (final) | `.\.venv\Scripts\python.exe -m compileall -q backend\app backend\main.py backend\tests` | `STATIC` | **`0`** | Clean compile |
| Empirical URI/redaction/contract probes (`task-58`, `task-72`) | Inline Python audit scripts against sanitizers, `validate_specialist_output`, `validate_upstream_result_for_handoff`, direct specialists, and `TestClient` staging app | `STATIC` + `FIXTURE` | **`0`** | Reproduced `URI-INGRESS-DELIM-131`, `URI-DOWNSTREAM-132`, `EVIDENCE-REF-SPECIALIST-GATE-131` (subsequently fixed), and loose sub-dict boundaries |
| Protected-file & whitespace diff check | `git diff --name-only develop -- <protected paths>; git diff --check` | `STATIC` | **`0`** | `0` protected-file diffs; `git diff --check` clean |

*(Live Ollama completion and live ephemeral Qdrant tests were not executed in this run: `8` Phase 5 `live` items deselected via `-k "not live"`, and `test_day129_blocked_model_parity_ram_host_01_and_env_89_01` skipped under `RAM-HOST-01`.)*

---

## 10. Governance and Prohibited-Action Parity Audit (`GOV_EXIT=0`)

- **Default-Disabled Feature Flags (`11/11 False`):** `AGENTS_ROUTES_ENABLED`, `DETERMINISTIC_ALERT_BRIDGE_ENABLED`, `KNOWLEDGE_RAG_ENABLED`, `LLM_ENABLED`, `LLM_PROVISIONAL_ROUTES_ENABLED`, `SIGMA_DETECTION_ENABLED`, `TI_ENABLED`, `TI_FEED_INGESTION_ENABLED`, `TI_PERSISTENCE_ENABLED`, `WEEK7_ALERT_ORCHESTRATION_ENABLED`, `EXPERIMENTAL_CITATION_ALIAS_ENABLED` all `False`.
- **Default vs Staging Route Isolation:** Default `main.app` has **`44`** OpenAPI paths and **`6/6`** protected probes return **`HTTP 404`** (`GET /api/v1/agents`, `GET /api/v1/investigations`, `POST /api/v1/investigations`, `GET /api/v1/investigations/inv-probe`, `POST /api/v1/llm/context`, `POST /api/v1/llm/generate-structured`). Staging gate returns `stg_on=True`, `stg_off=False`, `dev_on=False`, `tst_on=False`; `Settings(APP_ENV="production", AGENTS_ROUTES_ENABLED=True)` rejected fail-closed. Staging OpenAPI path count: **`47`**.
- **Advisory / Authorization Locks:** `advisory_only=True` and `action_authorization_granted=False` verified across all Phase 5 tests and runtime summary spy.
- **Canonical Scheduler:** Exactly **`1`** definition: `backend/app/agents/communication.py` (`execute_chained_handoff`).
- **Prohibited-Action Parity:** `PROHIBITED_HIGH_IMPACT_ACTIONS` (`22`) == `specialists/contracts.py::_FORBIDDEN_ACTION_REQUEST_KEYS` (`22`), exact set equality `True`.
- **Evidence-Ref Regex Parity:** `STRICT_EVIDENCE_REF_RE == _STRICT_EVIDENCE_REF_RE == frontend/src/lib/agents-api.ts:STRICT_EVIDENCE_REF_RE`.
- **MITRE Catalog:** `14` tactics / `64` curated techniques (offline).
- **Migrations:** `13` untouched SQL files, last `014_add_sch71_01_native_tenant_id_columns.sql` (zero Migration `014` execution, zero `015+`).
- **Prohibited / Network Imports:** `0` imports of `openai`, `langgraph`, `langchain`, `langchain_core`, `neo4j`, or `shap` across `backend/app/`; `0` imports of `requests`, `httpx`, `urllib`, `aiohttp`, or `socket` under `backend/app/agents/specialists/`.
- **Phase Boundary:** Strictly Phase 5. Zero Phase 6, SOAR, autonomous containment, new dependencies, or unapproved persistence.

---

## 11. Limitations, Blockers and Deferred Work

| ID | Status | Summary |
|---|---|---|
| **`URI-INGRESS-DELIM-131`** | Open (Characterized) | Raw space or `1x`-encoded `%20`/`%23`/`%2F`/`%3F`/`%0A` inside password breaks `http_contracts._CREDENTIAL_URI_RE` after decode and leaks across all 8 downstream sanitizers. |
| `URI-DOWNSTREAM-132` | Open (Characterized) | `1x..10x`, `%40`, `%ZZ`/`%FF`/`%C0%AF`/`%2`, and empty-user `%40` credential URIs leak in all 8 downstream sanitizers and evade specialist/handoff output gates; raw-scheme `%3A` leaks in `LOG`/`THR`/`MKD`. |
| `URI-INGRESS-FP-131` | Accepted Trade-Off | Non-secret strings mutating beyond 5 decode passes fail closed (`422`). |
| `RAM-HOST-01` | `BLOCKED` | Host `DJ` free RAM (`483–709.6 MB < 3,072.0 MB`) skipped `test_day129_blocked_model_parity_ram_host_01_and_env_89_01` and prevented live LLM inference claims. |
| `ADR-P5-IDEM-002` (Option A) | Deferred (PO Approval) | Concurrent duplicate race, retryable failure caching, and 8 Option A design risks (`IDEM-OPT-A-01..08`) remain open pending Project Owner approval. |
| `FLATTEN-NESTED-REF-131` | Open (Low, Characterized) | Direct `flatten_agent_result_envelope()` filters `evidence_refs_used` only; nested refs are blocked upstream by `handoff_security.py` + hardened `validate_specialist_output()` and downstream by `agents-api.ts`. |
| `LOOSE-SUBDICT-131` | Open (Low, Characterized) | `InvestigationPayloadDTO.events`/`.iocs` remain untyped `Dict[str, Any]`; event `severity` out-of-range coerces to `None`; event `timestamp` not strictly UTC-validated; direct `BoundedInvestigationQuery` omits HTTP secret/directive checks. |
| `SUMMARY-UI-COPY-131` | Open (Low, Shreyash) | `multi-agent-investigations-dashboard.tsx:1280` still states `"(summary scanning policy pending cybersecurity review)"`. |
| `SINGLE-STEP-DELIM-131` | Open (Low, DJ) | `endpoints/agents.py:424` passes no `upstream_sanitizer` to `execute_chained_handoff()`; delimiter neutralization does not run on single-step response `summary` wire text (safe in React plain-text rendering today). |
| `LIVE-PHASE5-TESTS` | Deferred | `8` Phase 5 `live` items deselected (`-k "not live"`). |
| `SCH-71-01` / Migration `014` & `015+` | Gated | Untouched and unexecuted. |

---

## 12. Deviations from the Existing Plan

1. **Plan Batch-2 Authorization Language:** `docs/security/weekly-plans/Week20_Pranjal_Daily_Plan.md` Section 3 labels Days 131–133 as recommendations-only because it was authored during Batch 1 (Days 127–130). The explicit Days 131–133 developer prompt superseded that status without editing the historical plan file (kept byte-for-byte unchanged).
2. **Execution Workstation & Git Author:** Commands executed on host `DJ` (`7.8 GB` RAM) rather than Pranjal's `16 GB` host; local git commit author metadata reflects the host's configured git identity (`dhananjayyy09`). Test totals are strictly isolated to host `DJ` and are never combined with Pranjal's or central integration counts.
3. **Attempt-1 Test Regex Fix:** First run of the new suite failed `1/61` due to `([^/]+)` truncating `STRICT_EVIDENCE_REF_RE` at an inner `/` character class in `test_day132_evidence_ref_and_contract_audit.py:251`; fixed to `(.+)` and re-verified (`61/61 passed`, exit `0`).
4. **No Cross-Developer or Protected-File Edits:** `URI-INGRESS-DELIM-131`, `URI-DOWNSTREAM-132`, `FLATTEN-NESTED-REF-131`, `SUMMARY-UI-COPY-131`, and `ADR-P5-IDEM-002` Option A were characterized and reported rather than patched in DJ's, Shreyash's, or protected `backend/app/llm/` files.

---

## 13. Advisory Recommendations for Next Project Batch

*(Advisory only — do not begin implementation without explicit Project Owner authorization.)*

1. **Close `URI-INGRESS-DELIM-131` and `URI-DOWNSTREAM-132` with One Unified URI Redaction Policy (DJ + Pranjal + PO for `backend/app/llm/`)**
   - **Rationale:** Closing delimiter-in-password bypasses (`%20`/`%23`/`%2F`/`%3F`/`%0A`) and adding bounded percent-decode checking to downstream sanitizers eliminates encoded credential leaks across logs, provider errors, embeddings, and specialist handoffs without creating divergent policies.
   - **Dependencies:** Explicit PO approval if modifying protected `backend/app/llm/provider_contract.py`; design review of ReDoS bounds and non-secret false-positive impact.
   - **Risks:** Medium (shared Phase 1–5 sanitizers; aggressive decoding can over-redact benign `%` text).
   - **Deliverables / Acceptance Criteria:** Single shared helper reusing `_MAX_SECRET_DECODE_PASSES = 5` semantics + delimiter-safe userinfo detection; flip characterization assertions in `test_day131_uri_redaction_and_summary_audit.py` and DJ's `test_day132_uri_redaction_audit.py` to assert block/non-leak across all 8 sanitizers and both output gates.
2. **Harden `ADR-P5-IDEM-002` Option A Design Before Implementation (DJ + Pranjal + PO)**
   - **Rationale:** Addressing `IDEM-OPT-A-01..07` during approval avoids shipping cross-task key reuse, cross-tenant LRU/inflight DoS, `id(loop)` recycling, shallow `.data` aliasing, and step-key collisions.
   - **Dependencies:** Explicit PO approval of Option A, `max_inflight`/per-tenant quotas, TTLs, and `--workers 1` topology.
   - **Risks:** Medium (async cancellation edge cases).
   - **Deliverables / Acceptance Criteria:** Updated Option A spec + implementation + all 8 adversarial test cases in Section 8 passing deterministically with zero unretrieved-exception warnings.
3. **Align Minor Cross-Stack Hardening Notes (DJ + Shreyash)**
   - **Rationale:** Keep `flatten_agent_result_envelope()` filtering all 5 nested ref surfaces (`FLATTEN-NESTED-REF-131`), wire `upstream_sanitizer` or delimiter neutralization on `endpoints/agents.py:424` (`SINGLE-STEP-DELIM-131`), and update the stale `"policy pending cybersecurity review"` note at `multi-agent-investigations-dashboard.tsx:1280` (`SUMMARY-UI-COPY-131`).
   - **Dependencies:** Cross-developer coordination on central integration; no schema changes required.
   - **Risks:** Low.
   - **Deliverables / Acceptance Criteria:** Flip `test_day132_characterize_flatten_envelope_only_filters_top_level_refs` to assert nested unsafe refs are stripped; update UI scope note to reflect accepted Option 3 posture.
4. **Targeted Typed Sub-Schema Evaluation for `events` & `iocs` (DJ + Pranjal + Shreyash)**
   - **Rationale:** Reduces ambiguity around malformed `events[].timestamp`, silent `events[].severity` coercion, unknown event/IOC keys, and direct `BoundedInvestigationQuery` secret/directive checks.
   - **Dependencies:** Coordinated tri-party DTO compatibility review (must NOT break existing callers or frontend payload shapes).
   - **Risks:** Medium (breaking change if strictness added abruptly to existing fixtures).
   - **Deliverables / Acceptance Criteria:** Approved optional migration plan for typed `EventInputDTO` / `IOCInputDTO` and parity checks across HTTP, specialists, and `agents-api.ts`.
5. **Dedicated Host Verification for Deferred Live Phase 5 & Model Benchmarks (`RAM-HOST-01`)**
   - **Rationale:** Unblocks the `8` deselected `live` tests and resource-guarded `llama3.2:latest` / `llama3.2:1b` evaluation without OOM risk.
   - **Dependencies:** Host with `>= 4 GB` free RAM (`check_model_readiness.py --require-ready` exit `0`).
   - **Risks:** Low (gated script prevents forced OOM loads).
   - **Deliverables / Acceptance Criteria:** Fresh live Qdrant/Ollama test run with pre/post collection hygiene and zero unverified pass claims.
