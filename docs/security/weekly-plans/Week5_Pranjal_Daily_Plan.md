# AutoSOC â€” Week 5 Individual Daily Plan (Pranjal)

**Owner:** Pranjal (Senior Cybersecurity Data Pipeline Engineer)
**Roadmap Position:** Phase 2 â€” Security Data Layer | Week 5: Parsing and Normalization
**Authoritative References:** [phase2-implementation-plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/phase2-implementation-plan.md), [security-data-contract.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/security-data-contract.md), [security-event-model.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/security-event-model.md)
**Verified Baseline:** `integration/day33` (`a644f30`) / `develop` (`149818b`)
**Branch:** `feature/pranjal/day34`
**Scope Notice:** This document tracks **Pranjal's** parsing, normalization, validation, source-contract, and detection-input quality work only. DJ's Redis/Kafka/PostgreSQL infrastructure and Shreyash's frontend rendering work appear strictly as external interface dependencies.

---

## 1. Continuity Recovery Log (Days 22â€“33 Verified from Git & Codebase)

Week 5 ("Parsing and Normalization") in [phase2-implementation-plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/phase2-implementation-plan.md#L94-L200) spans multiple implementation/hardening cycles because detection rules, lifecycle integrity, and Phase 8 security regressions were interleaved across Days 28â€“33. The completed state verified in Git on `149818b` (`develop`) is:

| Day Range | Verified Git Evidence | Summary of Completed Work (Pranjal Scope) | Classification |
| :--- | :--- | :--- | :--- |
| **Days 22â€“28** | `aa40e9f`..`e1da4ca`, [parser.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/parser.py), [normalizer.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/normalizer.py), [validation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/validation.py) | Hardened ingestion validation, implemented strict Linux `sshd` / PAM `auth` syslog parser, Zeek `conn.log` TSV and `dns.log` TSV parsers, bounded query contracts, Stage 4 semantic validation (`SemanticEventValidator`), and deterministic detection rules. | `ORIGINAL` / `CARRY-FORWARD` |
| **Days 29â€“30** | `e36a46e`, `662b576`, `cb36ed8`, [lifecycle.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/lifecycle.py) | Implemented canonical detection lifecycle policy (`open`, `investigating`, `resolved`, `false_positive`) and integrity/concurrency verification ([test_day29_lifecycle_integrity.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day29_lifecycle_integrity.py), [test_day30_lifecycle_integrity.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day30_lifecycle_integrity.py)). | `CARRY-FORWARD` |
| **Day 31** | `ed3aa70`, `a31d661` | Conducted adversarial security testing and hardened bounded JSON/XML/TSV parsing, identifier checks, and engine eligibility guards ([test_day31_adversarial_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day31_adversarial_security.py)). | `CARRY-FORWARD` |
| **Day 32** | `7bb0cc6`, `e77013b`, `599092e` | Audited all parsers/normalizers (`Sysmon`, `Zeek`, `Suricata`, `Auth`), hardened bounded ints/control chars/Zeek metadata consistency, and added regression suite ([test_day32_parsing_normalization.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day32_parsing_normalization.py)). | `CARRY-FORWARD` |
| **Day 33** | `eda2ece`, `a644f30`, `149818b` | Implemented pre-storage command-line & metadata secret redaction, structured metadata boolean flags (`timestamp_future`, `timestamp_stale`, `possible_duplicate`), configurable staleness/skew/naive-tz settings ([config.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/config.py)), Stage 4A severity/hash recovery parity, and UTF-8-safe 64 KiB `raw_event` truncation ([test_day33_redaction_metadata_recovery.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day33_redaction_metadata_recovery.py)). | `CARRY-FORWARD` |

---

## 2. Day 34 Plan â€” Source Coverage Expansion & Auth Parser Completion

> Note: The original Day 2 Phase 2 plan specified Week 5 parser completeness (`ZeekParser` TSV log family & `AuthParser` Windows EventLog XML + Linux syslog) without assigning exact calendar days. The specific Day 34 grouping below reflects the agreed Day 34 scope proposal.

### Day 34 Tasks
| Task ID | Task | Tag | Target Modules | Dependencies (External Interfaces) |
| :--- | :--- | :--- | :--- | :--- |
| **D34-A** | Expand stateless Zeek TSV parser & normalizer to support `http.log`, `ssl.log`, `files.log`, `weird.log`, and `notice.log` alongside `conn.log` and `dns.log`, with Zeek TSV backslash/hex unescaping (`\\`, `\xHH`), header directives (`#separator`, `#fields`, `#types`, `#unset_field`, `#empty_field`, `#set_separator`, `#path`), and per-log field disambiguation | `CARRY-FORWARD` / `PROPOSED` | `backend/app/events/parser.py`, `backend/app/events/normalizer.py` | DJ owns Zeek Kafka contract metadata updates (`kafka_contract.py`); Shreyash renders `metadata.source_fields` |
| **D34-B** | Implement safe XML parsing & normalization for `windows_event_log` EventIDs `4624`, `4625`, `4634`, `4648`, `4768`, `4769`, `4776` (XXE/DOCTYPE blocking, required `System` fields, `TargetUserName`/`TargetDomainName`, `LogonType` mapping + raw code preservation, `EventRecordID` -> `source_event_id`, Stage 1/Stage 4 category contracts) and promote `windows_event_log` out of `_UNSUPPORTED_SOURCES` | `CARRY-FORWARD` / `PROPOSED` | `backend/app/events/parser.py`, `backend/app/events/normalizer.py`, `backend/app/events/validation.py`, `backend/app/events/normalization_service.py` | DJ owns `RAW_SOURCE_TOPIC_MAP[WINDOWS_EVENT_LOG]` / `AUTH_SOURCE_COORDINATION_CONTRACT` alignment; Shreyash exposes `windows_event_log` source option |
| **D34-C** | Extend Linux `auth` syslog parser & normalizer to support `sudo` and `su` / `su-l` execution, failure, and PAM session records while preserving `sshd` and strictly rejecting arbitrary/incomplete syslog lines; redact sensitive command arguments in `sudo` commands | `PROPOSED` | `backend/app/events/parser.py`, `backend/app/events/normalizer.py` | Shared syslog ingestion via `source_type="auth"` |
| **D34-D** | Bump `PIPELINE_VERSION` (`0.2.0` -> `0.2.1`) reflecting backward-compatible schema v0.2 preservation with expanded parser/normalization outputs, and add explicit version-emission tests | `ORIGINAL` / `PROPOSED` | `backend/app/events/normalizer.py` | Downstream consumers tolerate `0.2.x` EventMetadata |

### Day 34 Parser Fixtures & Normalization Expectations
- **Zeek TSV (7 log types):**
  - `conn.log` -> `network.connection` (`network`, sev `1`)
  - `dns.log` -> `network.dns` (`network`, sev `1`, `domain` = lowercase `query` without trailing dot)
  - `http.log` -> `network.http` (`network`, sev `1`, `domain` = HTTP `host`; URI/credentials redacted if present)
  - `ssl.log` -> `network.connection` (`network`, sev `1`, `domain` = TLS `server_name`)
  - `files.log` -> `file.create` (`file`, sev `1`, `file_hash` + `metadata.hashes`, `source_event_id` = `uid` or `fuid`; `tx_hosts`/`rx_hosts`/`source`/`depth`/`mime_type` isolated in `source_fields`)
  - `weird.log` -> `network.alert` (`network`, sev `2`, boolean `notice` in `source_fields`, distinct from `notice.log`)
  - `notice.log` -> `alert.ids` (`alert`, sev `2`/`3`/`4` from `severity`, optional `src`/`dst` fallback when `id.orig_h`/`id.resp_h` unset)
  - Unknown TSV `#path` values (e.g., `x509`, `pe`, `dhcp`) remain `UNSUPPORTED` (`UNSUPPORTED_SOURCE_TYPE`).
- **Windows EventLog XML (`windows_event_log`):**
  - `4624` -> `auth.logon` (`auth`, sev `1`)
  - `4625` -> `auth.failure` (`auth`, sev `2`)
  - `4634` -> `auth.logoff` (`auth`, sev `1`)
  - `4648` -> `auth.logon` (`auth`, sev `1`, `action="explicit_credential_logon"`)
  - `4768` / `4769` / `4776` -> `auth.logon` (sev `1`) when `Status` is `0x0`/`0`/absent and `SubStatus` non-failing; `auth.failure` (sev `2`) on non-zero `Status`/`SubStatus`.
  - Required XML fields: `System.EventID`, `System.TimeCreated/@SystemTime`, `System.Computer`; `DOCTYPE`/`ENTITY` rejected.
  - Known numeric `LogonType` values (`0, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13`) preserve both integer `logon_type` and mapped `logon_type_name` + raw XML `LogonType`; unknown numbers preserve raw/numeric value without inventing fake names.
- **Linux PAM (`auth`):**
  - `sudo`: command execution (`USER=... ; COMMAND=...` -> `auth.logon`, redacted `command_line` + `source_fields.command` + `target_user`), failures (`incorrect password`, `user NOT in sudoers`, `a password is required` -> `auth.failure`), and `pam_unix(sudo:session|auth)` lines.
  - `su` / `su-l`: `(to <target>) <actor> on <tty>`, `Successful su for <target> by <actor>`, `FAILED su ...`, `FAILED SU (to <target>) ...`, and `pam_unix(su|su-l:session|auth)` lines.
  - Negative/incomplete syslog (`sudo[1]: secret : TTY=pts/0`, `cron[1]: ...`, unknown formats) rejected deterministically (`FAILED`).

### Day 34 Acceptance Criteria
1. All 7 Zeek TSV log types parse and normalize deterministically; `conn`/`dns` regression tests remain green; unknown TSV paths stay `UNSUPPORTED`.
2. All 7 Windows EventIDs parse safely with XXE blocked, `windows_event_log` removed from `_UNSUPPORTED_SOURCES` with full end-to-end tests, and unsupported EventIDs/malformed XML return structured errors.
3. Linux `sudo` and `su` success/failure/PAM session fixtures parse/normalize without breaking `sshd` or accepting arbitrary lines.
4. `PIPELINE_VERSION` updated cleanly (`0.2.1`) and verified in normalized output metadata.
5. Focused Day 34 tests and Pranjal-owned backend suites pass without weakening security assertions; any pre-Day-34 DJ coordination tests needing post-merge alignment are explicitly reported.

---

## 3. Day 35 Plan â€” Week 5 Closeout & Feature-Extractor Readiness Matrix

| Task ID | Task | Tag | Description & Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **D35-A** | Execute full Week 5 multi-source parsing, normalization, validation, and rejection-routing test matrix (`Sysmon`, `Suricata`, 7x `Zeek` TSV/JSON, `Windows EventLog` XML, Linux `sshd`/`sudo`/`su`) | `ORIGINAL` (Week 5 testing requirements) | Zero unhandled exceptions; 100% contract compliance on all 20 schema fields + Stage 4A/4B disposition separation | DJ live PostgreSQL / Redis / Kafka integration harness |
| **D35-B** | Verify input compatibility between all Week 5 normalized event outputs (including Day 34 additions) and Week 6 Feature Extraction schemas (`CategoricalFeatures`, `NetworkFeatures`, `ProcessFeatures`, `FileFeatures`, `DnsFeatures`, `TemporalFeatures`) | `PROPOSED` | Confirm `event_type`, `process`, `command_line`, `file_hash`, `domain`, `user`, and `metadata.*` feed feature extraction cleanly with zero missing required keys | Week 6 Sigma & Feature Extraction kickoff after Day 35 sign-off |
| **D35-C** | Reconcile integration contracts with DJ (`kafka_contract.py` topic map for `windows_event_log`, Redis dedup propagation, live DB persistence check) and Shreyash (`windows_event_log` UI selector, Zeek 7-log metadata display) | `CARRY-FORWARD` / `PROPOSED` | Central integration green across all three developer test suites without stale pre-Day-34 unsupported assertions | DJ & Shreyash Day 34/35 integration |


### Day 35 Central Integration Verification & Closure (`integration/day35`)
- **Merged Deliverables Verified:** `backend/app/events/normalizer.py` (`sudo` short `-p` redaction in `metadata.source_fields.message`) and all 9 Pranjal `test_section_2*` tests unified into `backend/tests/test_day35_week5_verification.py` (`16/16` tests passed in combined Day 35 file without silent drops).
- **Resolved Cross-Team & Known Items:**
  - **Zeek TSV/JSON DLQ Routing:** Fixed `_is_parse_failure_message` (`backend/app/events/kafka_bridge.py`) and verified both malformed Zeek TSV (`dns.log`, `http.log`, `ssl.log`, `conn.log`) and malformed Zeek JSON (`log_format`, `_path`, malformed/non-object JSON) route to `autosoc.errors.parse`, while genuine validation failures route to `autosoc.errors.validation` (confirmed via both bridge tests and live Kafka broker readback). Preserved established Day 24/25 `conn.log` vs other TSV log-type disposition semantics.
  - **Day 28 Combined Asyncpg Regression:** Resolved in integrated baseline; standalone (`6 passed`), combined Day 28â€“35 (`248 passed`), and full unified backend suite (`719 passed, 0 failed, 0 skipped`) passed with zero asyncpg pool errors.
- **Closure Status:** `INTEGRATION ACCEPTED WITH NON-BLOCKING LIMITATIONS` â€” Phase 2 Week 5 formally closed cleanly with `PIPELINE_VERSION == "0.2.1"`.
