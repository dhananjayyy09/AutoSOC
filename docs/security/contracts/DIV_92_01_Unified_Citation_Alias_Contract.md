# AutoSOC Phase 4 — Proposed Unified Citation-Alias Security Contract (`DIV-92-01`)

- **Contract Version:** `1.0.0` (Proposed — Coordination Specification for DJ & Central Integration)
- **Author / Security Owner:** Pranjal *(Cybersecurity Pipelines, Adversarial Evaluation & Evidence Integrity)*
- **Coordinated Backend Owner:** DJ (`backend/app/llm/citation_alias.py`)
- **Finding Reference:** `DIV-92-01` (with related findings `RISK-P4-01`, `SEC-ECHO-96-01`)
- **Feature Activation Status:** **`EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`** *(MUST remain disabled in `development`, `staging`, and `production` until unified central integration & explicit Project Owner authorization)*

---

## 1. Audited Implementations & Production Call Paths (`STATIC`)

Verified against `develop @ 7809cba` (`merge: integrate Day 96-98 into develop`):

1. **`backend/app/llm/citation_alias.py` (DJ-owned, untouched by Pranjal):**
   - Exports `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`, `CitationAliasRegistry`, `CitationAliasEntry`, `CitationAliasError`, `_normalize_alias_token()`, and `resolve_and_validate_aliased_security_output()`.
   - Re-exported in `backend/app/llm/__init__.py` only. **Zero production or staging FastAPI routes** (`main.py`, `endpoints/llm.py`, `service.py`, `rag_boundary.py`) invoke `CitationAliasRegistry` or rewrite prompt citations.
   - Direct test callers: `backend/tests/test_day94_runtime_telemetry_and_alias_experiment.py` (lines `456–460` explicitly assert `["[E1]", "E1"]` triggers `duplicate_alias_citation`), `test_phase4_pranjal_remediation.py`, `test_day92_95_central_integration.py`, and `test_day96_citation_alias_contract_reconciliation.py`.
2. **`backend/app/llm/security_evaluation.py` (Pranjal-owned canonical strict security reference):**
   - Exports `EVIDENCE_ALIAS_RE`, `validate_strict_evidence_alias_token()`, `EvidenceAliasRegistry` (`experimental_non_default = True`), `build_request_scoped_evidence_alias_map()`, `resolve_and_validate_evidence_aliases()`, and `inspect_citation_alias_contract_divergence()`.
   - **Zero active default route wiring**; strictly opt-in research/evaluation boundary.

---

## 2. Five Verified Behavioral Differences (`DIV-92-01`)

| # | Difference ID | `security_evaluation.py` (Pranjal Strict Reference) | `citation_alias.py` (DJ Experimental Module) | Security Impact |
|---|---|---|---|---|
| **1** | `token_regex_permits_bare_lowercase_and_unbounded_unicode_digits` | `re.compile(r"^\[E([1-9][0-9]{0,2})\]$", re.ASCII)` — exact bracketed uppercase ASCII `[E1]`..`[E999]` ONLY | `re.compile(r"^\[?(E[1-9]\d*)\]?$", re.IGNORECASE)` (`line 45`, **no `re.ASCII`**) — accepts bare `"E1"`, lowercase `"[e1]"`, unbounded `"[E1000]"`, and non-ASCII Unicode digits `"[E1\u0662]"` (`[E1٢]`) / `"[E1\u0968]"` (`[E1२]`) | Canonicalization ambiguity, Unicode-digit spoofing, and silent normalization of malformed model output |
| **2** | `whitespace_stripped_before_regex_match` | Rejects leading/trailing whitespace (`" [E1] "` fails closed before regex) | `_normalize_alias_token()` calls `.strip()` (`line 71`) before regex matching | Masks whitespace/newline injection around alias tokens |
| **3** | `lifecycle_check_uses_is_true_accepting_none_on_direct_context_chunks` | Requires strict **`is False`** on `is_expired`, `revoked`, and `is_untrusted_data` (all 26 non-`(False, False, False)` combinations of `{None, True, False}^3` excluded) | `from_rag_bundle()` (`lines 150–155`) checks `is True` (`chunk.is_expired is True`, `chunk.revoked is True`, `chunk.is_untrusted_data is True`) | Directly constructed chunks with missing/`None` lifecycle flags can pass into the alias map instead of failing closed |
| **4** | `missing_request_id_binding` | Mandatory non-empty `_STRICT_REQUEST_ID_RE` (`re.ASCII`, `1..128` chars) bound at issuance and verified at resolution (`alias_request_scope_mismatch`) | `CitationAliasRegistry` has **no `request_id` attribute or validation** | Enables cross-request replay if a registry instance or alias token leaks across request contexts |
| **5** | `missing_ttl_and_expiry_enforcement` | Mandatory finite `0 < ttl_seconds <= 3600`, monotonic `issued_at_monotonic` / `expires_at_monotonic`, rejecting expired (`now >= expires_at` -> `alias_registry_expired`), backdated (`now < issued_at` -> `alias_registry_not_yet_valid`), and bool/NaN/Inf clocks | `CitationAliasRegistry` has **no TTL, expiry, or clock-skew enforcement** | Stale registries remain indefinitely valid in memory if cached or reused |

> **Additional Error-Hygiene Finding (`SEC-ECHO-96-01`):** `citation_alias.py:186` interpolates `scrub_llm_error_message(str(raw_alias))` into `CitationAliasError` messages. Under the unified contract, rejection messages MUST NOT echo raw caller- or model-supplied reference tokens.

---

## 3. Proposed Unified Strict Contract (v1.0.0)

Before `EXPERIMENTAL_CITATION_ALIAS_ENABLED` can ever be considered for staging evaluation, BOTH registries MUST converge onto a single shared contract with the following mandatory invariants:

### 3.1 `request_id` Contract
- **Type & Format:** Non-empty `str` matching `^[A-Za-z0-9._:-]{1,128}$` with `re.ASCII` (no whitespace, control, Bidi, invisible, or oversized strings).
- **Binding:** Bound immutably at registry creation and strictly equality-checked (`provided_request_id == registry.request_id`) on every resolution call.
- **Failure Mode:** Missing, `None`, malformed, oversized, or mismatched `request_id` -> immediate fail-closed rejection (`alias_request_scope_mismatch` / `ValueError`), returning zero resolved references.

### 3.2 `tenant_id` Contract
- **Type & Format:** Non-empty `str` matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` with `re.ASCII`, normalized lowercase, derived strictly from server-authenticated principal scope (never from client headers or model output).
- **Binding:** Every eligible retrieved chunk MUST carry `chunk.tenant_id == registry.tenant_id`. Any cross-tenant or unscoped chunk is excluded (or raises fail-closed on explicit cross-tenant bundle mismatch) and NEVER assigned an alias.
- **Failure Mode:** Missing, `None`, blank, malformed, oversized, or mismatched `tenant_id` -> fail-closed rejection (`alias_tenant_scope_mismatch`).

### 3.3 Alias TTL, Expiration & Clock-Skew Contract
- **Issuance:** Every registry records monotonic `issued_at_monotonic` and `expires_at_monotonic = issued_at_monotonic + ttl_seconds` with strict finite `0 < ttl_seconds <= 3600.0` (rejecting `bool`, `NaN`, `Inf`, `<= 0`, `> 3600`).
- **Resolution Check:**
  - Valid window is the closed monotonic interval `[issued_at_monotonic, expires_at_monotonic]`.
  - Non-finite or `bool` `now_monotonic` -> treated as expired (`alias_registry_expired`).
  - `now_monotonic > expires_at_monotonic` -> rejected (`alias_registry_expired`).
  - `now_monotonic < issued_at_monotonic` -> rejected (`alias_registry_not_yet_valid`, guarding backdated/skewed clocks).
- **Replay / Stale Rejection:** Registries are ephemeral per-request objects; stale registries and aliases from prior requests cannot resolve after TTL expiry or across rotated `request_id`s.

### 3.4 Exact Alias Regex & Accepted Token Format
- **Canonical Validator:** `app.llm.security_evaluation.validate_strict_evidence_alias_token(token)`
- **Exact Pattern:** `re.compile(r"^\[E([1-9][0-9]{0,2})\]$", re.ASCII)`
- **Accepted Set:** Exact strings `"[E1]"` through `"[E999]"` ONLY (`<= 6` ASCII chars).
- **Explicitly Rejected (No Silent Normalization):**
  - Bare `"E1"`, lowercase `"[e1]"`, mixed-case `"[e1]"`, padded `" [E1] "` or `"[E1]\n"`
  - Zero `"[E0]"`, leading zeros `"[E01]"` / `"[E001]"`, negative `"[E-1]"`, out-of-range `"[E1000]"`
  - Malformed brackets (`"[[E1]]"`, `"[E1"`, `"E1]"`, `"(E1)"`, `"{E1}"`)
  - Unicode lookalikes (`"［Ｅ１］"`, Cyrillic `"[Е1]"`, Greek `"[Ε1]"`) and non-ASCII digits (`"[E1٢]"`, `"[E1२]"`, `"[E1২]"`, `"[E¹]"`)
  - Invisible, variation-selector, tag, or Bidi characters (`\u200b`, `\ufe0f`, `\U000e0100`, `\U000e0061`, `\u202e`)
  - MITRE technique/tactic IDs (`"T1110"`, `"T1110.001"`, `"[T1110]"`, `"TA0006"`)
  - Direct canonical `rag:...` references injected in alias-scoped mode (`cross_tenant_or_unscoped_canonical_ref` / `ambiguous_mixed_alias_canonical_ref`)
  - Non-strings (`None`, `int`, `bool`, `dict`, `list`) and oversized strings (`len > 6`)

### 3.5 Strict Lifecycle & Missing-Value Handling
- An evidence chunk is eligible for alias assignment **if and only if ALL** hold:
  - `tenant_id == registry.tenant_id`
  - `is_expired is False`
  - `revoked is False`
  - `is_untrusted_data is False`
  - `is_operational_eligible is True` (when present on `LLMRagContextChunk`)
- Any `None`, `True`, string `"false"`, integer `0`, or missing lifecycle field fails closed and is recorded in `excluded_ineligible_refs` without receiving an alias.

### 3.6 Trust-Boundary, Duplicate & Error-Hygiene Rules
- **Untrusted Model Tokens Stay Untrusted:** Aliases in free text (`summary`, `recommended_next_step`) are NEVER resolved or promoted into `evidence_refs`. Only validated aliases in structured `evidence_refs` / `mitre_references[*].supporting_evidence_refs` that match a server-issued binding for the active `(request_id, tenant_id)` resolve to canonical IDs and then pass the full fail-closed `validate_untrusted_llm_output_security()` gate.
- **No Duplicates / Ambiguity:** Duplicate aliases or multiple aliases mapping to the same canonical item fail closed (`duplicate_evidence_alias`, `ambiguous_duplicate_canonical_target`).
- **No Raw Token Echo (`SEC-ECHO-96-01`):** Error and violation messages MUST use static sanitized diagnostics without echoing raw caller- or model-supplied reference strings, cross-tenant IDs, or secrets.
- **Authorization Invariant:** `action_authorization_granted` remains `False` across all resolved, refused, and rejected outcomes.

---

## 4. Coordinated Migration Checklist for DJ & Central Integration

To close `DIV-92-01` safely in a future coordinated integration cycle (NOT executed by Pranjal here):

1. **DJ (`backend/app/llm/citation_alias.py`):**
   - Replace `_ALIAS_TOKEN_RE` and `_normalize_alias_token()` with direct delegation to `validate_strict_evidence_alias_token()`.
   - Update `CitationAliasRegistry.from_rag_bundle()` to require `request_id: str`, `ttl_seconds: float`, `now_monotonic: Optional[float]`, and strict `is False` checks on `is_expired`, `revoked`, and `is_untrusted_data`.
   - Enforce `request_id`, `tenant_id`, expiry, and backdate checks inside `resolve_alias()` and `resolve_and_validate_aliased_security_output()`.
   - Remove raw `{raw_alias}` interpolation at `citation_alias.py:186` (`SEC-ECHO-96-01`).
2. **DJ (`backend/tests/test_day94_runtime_telemetry_and_alias_experiment.py`):**
   - Update lines `456–460` so bare `"E1"` is asserted as rejected (`malformed_evidence_alias`) rather than normalized into `duplicate_alias_citation`, and add `request_id` / `ttl_seconds` arguments to registry fixtures.
3. **Governance Gate:** Keep `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False` until separate Project Owner authorization follows unified central verification.
