# Downstream URI Credential Redaction — Remediation Design & Patch Proposal (`URI-DOWNSTREAM-132`)

- **Status:** **`OPEN / BLOCKED — PROPOSAL ONLY (NO CODE MODIFIED)`**
- **Governance Gate:** `backend/app/llm/provider_contract.py` is **explicitly protected** (`0 diffs` allowed without explicit Project Owner authorization). No edits were made to `provider_contract.py`, nor were indirect edits made to coupled modules (`core/logging.py`, `core/threat_sanitization.py`, `events/normalizer.py`, `agents/specialists/contracts.py`, `agents/contracts.py`) so governance is neither circumvented nor left inconsistent.
- **Owner:** DJ *(with Pranjal cybersecurity review and Project Owner sign-off for `backend/app/llm/`)*
- **Branch / Baseline:** `feature/dj/day134-137` from `develop @ 87ee9f5ff0ba17cd4ce07fe12471fc8c0ecb28f3` (plan commit `e13c9ae`)

---

## 1. End-to-End Data-Flow Trace

```text
HTTP / Client Ingress (RESOLVED: SEC-127-URI-DEPTH-01, URI-INGRESS-DELIM-131)
  frontend/src/lib/agents-api.ts::containsInlineSecret()
  backend/app/agents/http_contracts.py::_contains_inline_secret()
    [5-pass bounded percent-decode + delimiter-in-password + structural-delim view, fail-closed]
       |
       |  (Bypass possible if data enters via internal logs, Kafka/raw events,
       |   provider exception text, or direct specialist invocations)
       v
Downstream Sanitization Graph (3 coupled branches — ALL currently leak encoded URIs)
  Branch 1 — Logging / Threat / Markdown:
    backend/app/core/logging.py:13,40        sanitize_log_text()           [_URI_CREDENTIALS_RE]
      <- backend/app/core/threat_sanitization.py:354   sanitize_untrusted_threat_text()
      <- backend/app/core/threat_sanitization.py:461   sanitize_untrusted_markdown_text()

  Branch 2 — Normalizer / Embedding:
    backend/app/events/normalizer.py:121,245 redact_sensitive_text()       [_CMD_URI_USERINFO_RE]
      <- backend/app/core/threat_sanitization.py:907,918 sanitize_embedding_text()

  Branch 3 — Protected LLM Provider / Agent Error / Specialist / Gates:
    backend/app/llm/provider_contract.py:72,110,127  scrub_llm_error_message()  [PROTECTED]
      [_URL_CREDENTIALS_RE -> falls back at line 127 to sanitize_embedding_text()]
      <- backend/app/agents/contracts.py:210         sanitize_agent_error_message()
      <- backend/app/agents/contracts.py             AgentResultEnvelope._scrub_summary
      <- backend/app/agents/specialists/contracts.py:646  sanitize_untrusted_specialist_text()
           (also calls sanitize_untrusted_threat_text())
      <- Output Gate 1: backend/app/agents/specialists/contracts.py::validate_specialist_output()
      <- Output Gate 2: backend/app/agents/specialists/handoff_security.py::validate_upstream_result_for_handoff()
```

**Key Finding:** The issue is **NOT** isolated to `backend/app/llm/provider_contract.py`. It affects **all eight downstream sanitizers** and **both output gates** because none of the three root regex functions (`logging.py`, `normalizer.py`, `provider_contract.py`) performs bounded percent-decoding or delimiter-safe credential-URI detection before matching.

---

## 2. Root-Cause Breakdown by Case

| Adversarial Case | `logging.py:13` | `normalizer.py:121` | `provider_contract.py:72` *(protected)* | Root Cause |
|---|---|---|---|---|
| Plaintext `scheme://user:pass@host` | Redacts | Redacts | Redacts | Matches literal `://`, `:`, `@` |
| Empty username `redis://:pass@host` | Redacts (`[^/\s"'`]*`) | Redacts (`[^\s/@"'`]+`) | Regex misses (`[^/@:\s]+`); caught only via line 127 `sanitize_embedding_text` fallback | `provider_contract.py` requires `>= 1` username char |
| `1x..10x` encoded (`%3A%2F%2F...%40`) | **LEAKS** | **LEAKS** | **LEAKS** | Zero percent-decoding before matching |
| Raw scheme + encoded `@` (`://svc:pass%40host`) | **LEAKS** | **LEAKS** | **LEAKS** | Requires literal `@` |
| Raw scheme + encoded `:` (`://svc%3Apass@host`) | **LEAKS** | Redacts | Redacts via line 127 fallback | `logging.py` requires literal `:` |
| Malformed `%ZZ`, `%FF`, `%C0%AF`, truncated `%2` | **LEAKS** | **LEAKS** | **LEAKS** | Zero percent-decoding (`errors="replace"` fallback absent) |
| Encoded delimiters in password (`%20`, `%23`, `%2F`, `%3F`, `%0A`, `%25`) | **LEAKS** | **LEAKS** | **LEAKS** | Even after decoding, `[^\s/@#?]+@` breaks on delimiters |
| Unicode password (`päss_...`) raw vs encoded | Raw redacts / Enc **LEAKS** | Raw redacts / Enc **LEAKS** | Raw redacts / Enc **LEAKS** | Encoded form skips decoding; UTF-8 bytes unparsed |
| Multiline exception with literal `\n` | Redacts line-by-line | Redacts | `first_line = text.splitlines()[0]` drops subsequent lines | `provider_contract.py:121` truncates before calling `sanitize_embedding_text` |

---

## 3. Unified Remediation Design *(Proposed — Pending PO Authorization)*

### 3.1 Single Shared Helper: `redact_encoded_credential_uris()`

Introduce **one** stdlib-only, linear-time, token-scoped helper (recommended location: `backend/app/core/logging.py`, imported by all three branches — zero circular imports, zero new dependencies):

1. **Fast-path guard (zero overhead on normal text):** If `"%" not in text` and `"://" not in text`, return `text` immediately.
2. **Token-scoped scanning (avoids over-redacting benign prose):** Split using `re.finditer(r"[^\s\"'`<>(),;]+", text)` so only individual URI-like tokens (never entire log lines or `"hello world"` sentences) are evaluated.
3. **Skip non-URI tokens cheaply:** Ignore tokens unless they contain `"://"` OR match case-insensitive `%3a%2f%2f` / `%253a` / `%2525` (`_PERCENT_NESTED_MARKER_RE`).
   - *Result:* `"100%25 verified"`, `"not_a_uri_%ZZ"`, and `"hello world"` encoded `6x` are **never** mutated (fixes false-positive risk for logs/telemetry!).
4. **Bounded 5-pass decode + delimiter-safe matching (matches ingress contract):**
   - On each pass (`0..5`), test the candidate token against:
     - `_CREDENTIAL_URI_RE`: `r"[a-z][a-z0-9+.-]{1,15}://[^\s/@:#?]*:[^\s/@#?]+@"`
     - `_CREDENTIAL_URI_DELIM_AUTH_RE`: `r"[a-z][a-z0-9+.-]{1,15}://[^\s/@:#?]*:(?!\d{1,5}(?:/|\s|$))[^@]{1,512}@"`
     - `_unquote_structural_uri_delims(candidate)` (decodes only `scheme%3A%2F%2F` → `scheme://`, `%3A` → `:`, `%40` → `@`, tested with `_CREDENTIAL_URI_RE`).
   - Decode once via `urllib.parse.unquote(candidate, errors="replace")`. Stop early when `decoded == candidate`.
   - **Fail-closed on ambiguous over-depth URI tokens:** If the token still mutates after 5 passes **AND** starts with `[a-z][a-z0-9+.-]{1,15}(?:://|%3a|%25)` (URI-like prefix), redact the token to `"[REDACTED_CREDENTIAL_URI]"`.
   - **Malformed percent handling:** Wait — what about `postgresql%3A%2F%2Fsvc%3ACANARY%ZZ%40db.internal`? `unquote(..., errors="replace")` leaves `%ZZ` untouched while decoding `%3A`, `%2F`, `%40`, so pass 1 immediately matches and replaces the entire token with `"[REDACTED_CREDENTIAL_URI]"`.
   - **Raw space in password (cross-token edge case):** Already caught by existing `_URI_CREDENTIALS_RE`? No — if a raw space splits `postgresql://svc:CANARY` and `word@db.internal`, run a **pre-pass** line-level `_CREDENTIAL_URI_DELIM_AUTH_RE.sub(r"\1[REDACTED]@", text)` before token splitting!

### 3.2 Exact Proposed Patch Sites *(Requires Explicit PO Approval for #3)*

| # | File | Protected? | Proposed Change (Narrowest Safe Diff) |
|---|---|---|---|
| 1 | `backend/app/core/logging.py` | No | Add `redact_encoded_credential_uris(text)` helper + call inside `sanitize_log_text()` immediately after `_URI_CREDENTIALS_RE.sub(...)`. Also allow empty/encoded-colon userinfo (`[^/\s"'`]*` already handles empty user; `_unquote_structural_uri_delims` handles `%3A`). |
| 2 | `backend/app/events/normalizer.py` | No | Call `redact_encoded_credential_uris()` inside `redact_sensitive_text()` right after `_CMD_URI_USERINFO_RE.sub(...)` (protects `sanitize_embedding_text()` too). |
| 3 | **`backend/app/llm/provider_contract.py`** | **YES — BLOCKED** | (a) Change `_URL_CREDENTIALS_RE` username class from `[^/@:\s]+` → `[^/@:\s]*` so empty-username URIs are redacted directly even if `threat_sanitization` import fails; (b) Call `redact_encoded_credential_uris()` directly after line 110 (`_URL_CREDENTIALS_RE.sub(...)`) **before** `first_line = text.splitlines()[0]` so encoded/multiline credential URIs are redacted regardless of fallback import status. |
| 4 | `backend/app/core/threat_sanitization.py` | Coupled to #3 | Automatically inherits protection via `sanitize_log_text` (`THR`/`MKD`) and `redact_sensitive_text` (`EMB`); add no duplicate regexes. |
| 5 | `backend/app/agents/specialists/contracts.py` | No | Inherits protection via `scrub_llm_error_message` and `sanitize_untrusted_threat_text`; flip `validate_specialist_output()` secret check to also fail closed on `"[REDACTED_CREDENTIAL_URI]"` or `_contains_inline_secret` check (optional defense-in-depth — confirm with Pranjal). |
| 6 | `backend/app/agents/contracts.py` | No | Inherits automatically via `scrub_llm_error_message` (`sanitize_agent_error_message`, `AgentResultEnvelope._scrub_summary`). |

### 3.3 Illustrative Patch Sketch for `backend/app/llm/provider_contract.py` *(NOT APPLIED)*

```diff
-_URL_CREDENTIALS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@:\s]+:[^/@\s]+)@")
+_URL_CREDENTIALS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@:\s]*:[^/@\s]+)@")
...
     text = _URL_CREDENTIALS_RE.sub(r"\1[REDACTED]@", text)
+    from app.core.logging import redact_encoded_credential_uris
+    text = redact_encoded_credential_uris(text)
     text = _SECRET_PATTERN_RE.sub("[REDACTED]", text)
```

---

## 4. Risks, ReDoS & False-Positive Analysis

1. **ReDoS Safety:** Every regex uses bounded quantifiers (`{1,15}`, `{1,512}`) and disjoint negated character classes (`[^\s/@:#?]`, `[^@]`). Maximum decode iterations capped at `5` per token; cap max tokens/length evaluated (e.g., `max_length` of caller or `64 KiB` slice) to avoid CPU amplification on multi-megabyte strings.
2. **False-Positive Impact:** Benign URLs (`https://example.com/status?ok=1`), emails (`alice@example.com`), `host:port/... email alice@example.com`, `100%25 verified`, `not_a_uri_%ZZ`, and `6x`-encoded non-URI prose (`"hello world"`) are all preserved verbatim. Only URI-prefixed strings still mutating after 5 passes fail closed to `[REDACTED_CREDENTIAL_URI]`.
3. **Behavioral Impact on Existing Tests:** Phase 1–5 callers that expect encoded non-secret strings inside logs or embeddings stay unchanged; callers feeding credential URIs will now emit `[REDACTED_CREDENTIAL_URI]`, triggering `secret_redacted=True` accurately in `UntrustedTextFlags` and `SpecialistUntrustedInputReport`!
4. **Why Not Partially Patch Non-`llm/` Files Today:** Patching `logging.py`/`normalizer.py` without PO approval for `provider_contract.py` would implicitly change `scrub_llm_error_message()`'s runtime behavior via its line 127 import while leaving `provider_contract.py`'s direct regex and fallback path unpatched. One atomic, PO-approved unified patch avoids circumvention and policy drift.

---

## 5. Proposed Regression-Test Matrix (Post-Approval Acceptance)

All 8 sanitizers: `LOG` (`sanitize_log_text`), `SCR` (`scrub_llm_error_message`), `EMB` (`sanitize_embedding_text`), `THR` (`sanitize_untrusted_threat_text`), `MKD` (`sanitize_untrusted_markdown_text`), `NRM` (`redact_sensitive_text`), `SPC` (`sanitize_untrusted_specialist_text`), `AGT` (`sanitize_agent_error_message`).  
Both output gates: `GATE-1` (`validate_specialist_output()`), `GATE-2` (`validate_upstream_result_for_handoff()`).

| # | Case | Expected `LOG`..`AGT` (8/8) | Expected `GATE-1` & `GATE-2` |
|---|---|---|---|
| 1 | Plaintext `postgresql://svc:CANARY@db.internal:5432/autosoc` | Redacted (no `CANARY`) | Rejected / scrubbed (no `CANARY`) |
| 2 | Empty username `redis://:CANARY@cache.internal:6379/0` | Redacted (no `CANARY`) | Rejected / scrubbed (incl. mocked `threat_sanitization` ImportError for `SCR`) |
| 3 | `1x`, `2x`, `3x`, `4x`, `5x`, `6x`, `10x` encoded URI | Redacted (`[REDACTED_CREDENTIAL_URI]`) | Rejected / scrubbed (no `CANARY`) |
| 4 | Raw scheme + encoded `@` (`://svc:CANARY%40host`) & empty-user `%40` | Redacted (no `CANARY`) | Rejected / scrubbed |
| 5 | Raw scheme + encoded `:` (`://svc%3ACANARY@host`) | Redacted (no `CANARY`) | Rejected / scrubbed |
| 6 | Malformed `%ZZ`, invalid UTF-8 `%FF`/`%C0%AF`, truncated `%2` | Redacted (no `CANARY`) | Rejected / scrubbed |
| 7 | Encoded delimiters in password (`%20`, `%23`, `%2F`, `%3F`, `%0A`, `%25`) | Redacted (no `CANARY`) | Rejected / scrubbed |
| 8 | Raw space in password (`postgresql://svc:CANARY word@db.internal`) | Redacted (no `CANARY`) | Rejected / scrubbed |
| 9 | Unicode password (`päss_CANARY`, raw & `1x`-encoded) | Redacted (no `CANARY`) | Rejected / scrubbed |
| 10 | Multiline provider error (`"timeout\npostgresql%3A%2F%2Fsvc%3ACANARY%40db"`) | Redacted (no `CANARY`) | Rejected / scrubbed |
| 11 | Benign allowlist (`https://example.com/status?ok=1`, `curated://...`, `100%25 verified`, `not_a_uri_%ZZ`, `alice@example.com`, `host:5432/db contact alice@example.com`, `6x` `"hello world"`) | Preserved verbatim (zero FP) | Accepted |
| 12 | ReDoS timing guard (`50 KB` repeated `%25` + benign prefix) | Completes `< 50 ms` | No hang |

*Status remains **`OPEN / BLOCKED`** pending explicit Project Owner authorization to modify `backend/app/llm/provider_contract.py` and execute this unified patch in an authorized batch.*
