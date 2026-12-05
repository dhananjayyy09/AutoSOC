# AutoSOC — Week 6 Daily Implementation Plan (Pranjal)

**Owner:** Pranjal (Cybersecurity Data Processing, Feature Extraction & Threat-Detection Engineering)  
**Roadmap Position:** Phase 2 — Security Data Layer | Week 6: Feature Extraction and Detection  
**Authoritative References:** [phase2-implementation-plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/phase2-implementation-plan.md#L203-L303), [security-data-contract.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/security-data-contract.md#L322-L478), [detection-pipeline.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/detection-pipeline.md#L199-L260), [Week5_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week5_Pranjal_Daily_Plan.md)  
**Verified Baseline:** `develop` (`0cc505b`, promoting `integration/day39` `980fe16`, `PIPELINE_VERSION == "0.2.1"`)
**Branch:** `feature/pranjal/day40`
**Scope Notice:** Tracks Pranjal's feature extraction, pySigma pipeline, curated Sigma rules, and `DetectionResult` logic only. DJ's database/API persistence and Shreyash's frontend rendering appear strictly as coordinated interface dependencies.

---

## 1. Day 36 — Feature Extraction & pySigma Detection Foundation *(Implemented)*

- **Project Week / Day:** Week 6, Day 1 (Project Day 36).
- **Objective:** Establish deterministic `EventFeatures` extraction over validated `NormalizedSecurityEvent` outputs and build a safe, read-only pySigma YAML parsing, field-mapping, and in-process evaluation foundation without adding ML models or rolling-window behavioral state.
- **Pranjal Workstream Tasks Implemented:**
  1. Implemented [DeterministicFeatureExtractor](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/features.py) (`FeatureExtractorProtocol` compliant, non-mutating, deterministic) emitting [EventFeatures](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/schemas.py#L403-L410) across:
     - `categorical.*` (`event_type`, `event_category`, `source`, `protocol`, `severity`, `is_internal_src`, `is_internal_dst`)
     - `network.*` (`src_ip_private`, `dst_ip_private`, `dst_port_well_known`, `dst_port_suspicious`, `geo_country_src`, `geo_country_dst`, `is_external_to_internal`, excluding RFC 5737/3849 test-nets from internal CIDRs)
     - `process.*` (`process_name`, `has_encoded_command`, `command_line_length`, `parent_child_suspicious`, `is_lolbin`)
     - `file.*` (`has_hash`, `hash_known_malware` from metadata if present, `file_extension` from `process_path` / `TargetFilename` / `filename`)
     - `dns.*` (`domain_length`, `subdomain_count`, `tld`, `domain_entropy` Shannon entropy)
     - `temporal.*` (`hour_of_day`, `day_of_week`, `is_business_hours`)
  2. Implemented [sigma_pipeline.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/sigma_pipeline.py) using `yaml.safe_load` (`REQ-INPUT-010`) + `pysigma==2.3.0`: bounded YAML loader (64 KiB / depth / node / regex length / control-char checks), read-only directory loader with traversal guard, pySigma `ProcessingPipeline` (`build_autosoc_sigma_pipeline`) mapping Sigma fields onto `NormalizedSecurityEvent` + `EventFeatures`, `SigmaRuleMetadata` + MITRE ATT&CK tactic/technique extraction, and explicit rejection of unsupported correlations/aggregations/logsources (`SigmaParseError` vs `SigmaUnsupportedRuleError`).
  3. Implemented [sigma_engine.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/sigma_engine.py) (`DetectionEngineProtocol` compliant): deterministic single-event and batch in-process evaluator enforcing normalized-event eligibility & `possible_duplicate` exclusion, basename-safe Windows `ParentImage` matching, fault isolation per rule, canonical `DetectionResult` output (`detector_type == rule_sigma`, `confidence == 1.0`, `feature_snapshot`, `evidence`), and `sigma_result_to_detection_candidate` compatibility bridge to Day 28 `DetectionCandidate`.
  4. Curated 5 initial high-confidence single-event Sigma YAML rules under [rules_sigma](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma):
     - Encoded PowerShell (`T1059.001`)
     - Windows LOLBIN Proxy Abuse (`T1218`)
     - Suspicious Office/Daemon Parent-Child Spawning (`T1055`)
     - High-Entropy / Deep Subdomain DNS Query (`T1071.004`)
     - OS Credential Dumping Process Indicators (`T1003`)
  5. Added unit, adversarial, protocol, and end-to-end tests in [test_day36_feature_sigma_foundation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day36_feature_sigma_foundation.py) and pinned `pyyaml==6.0.4` and `pysigma==2.3.0` in [requirements.txt](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/requirements.txt).
- **Dependencies & Coordination:**
  - Coordinated `EventFeatures`, `DetectionResult`, and `DetectionCandidate` alignment with DJ so PostgreSQL `detection_results` / `detections` persistence can integrate cleanly without mutating Week 5 `NormalizedEvent` rows.
  - Shared interface status with Shreyash: frontend must continue consuming only stabilized detection/event endpoints rather than unpersisted experimental feature snapshots.
- **Verification & Acceptance Criteria:** All feature groups emit deterministic `EventFeatures`; unsafe YAML / unsupported aggregations fail cleanly without crashing; all 5 curated rules parse cleanly and pass positive match + benign negative regression tests through real `DeterministicEventNormalizer` -> `DeterministicFeatureExtractor` -> `SigmaDetectionEngine`.
- **Explicit Out of Scope:** ML detection/scoring, rolling-window `behavioral.*` features, `temporal.time_since_last_event_from_host`, cross-event correlation engine, and modifying DJ/Shreyash modules or `ChangeLog.md`/`Decisions.md`/`Flow.md`.

---

## 2. Day 37 — Source-Specific Sigma Mappings, Feature Preservation & Persistence Alignment *(Implemented)*

- **Project Week / Day:** Week 6, Day 2 (Project Day 37).
- **Objective:** Expand `sigma_pipeline.py` and `sigma_engine.py` across Sysmon (`10, 11, 12, 13`), Zeek (`http, ssl, files`), Suricata EVE `alert`, Windows EventLog (`4624, 4625, 4648`), and Linux `auth` (`sudo, sshd`) using verified Week 5 normalized fields, align `DetectionResult` / `rule_metadata` vs `explanation_data` cleanly with DJ's PostgreSQL persistence layer, preserve deterministic feature extraction, and add a small verified set of curated rules.
- **Pranjal Workstream Tasks Implemented:**
  1. **Expanded pySigma Source & Field Mappings (`sigma_pipeline.py`):**
     - Added explicit verified field mappings for Sysmon EventIDs `10` (`TargetImage`, `SourceImage`, `GrantedAccess`, `CallTrace`, `SourceUser`, `TargetUser`, `SourceProcessId`, `TargetProcessId`, `SourceProcessGUID`, `TargetProcessGUID`, `SourceThreadId`, `RuleName`), `11` (`TargetFilename`, `CreationUtcTime`, `ProcessId`), and `12`/`13` (`EventType`, `TargetObject`, `Details`).
     - Added Zeek mappings across `http` (`method`, `uri`, `user_agent`, `status_code`, `status_msg`, `referrer`, `trans_depth`, `request_body_len`, `response_body_len`, `orig_mime_types`, `resp_mime_types`, `orig_fuids`, `resp_fuids`, proxy aliases `cs-method`/`c-uri`/`cs-host`/`cs-user-agent`/`sc-status`), `ssl` (`server_name`, `cipher`, `version`/`ssl_version`, `curve`, `ssl_history`, `validation_status`, `next_protocol`, `resumed`, `established`, `cert_chain_fuids`, `client_cert_chain_fuids`, `subject`, `issuer`, `ja3`, `ja3s`), `files` (`fuid`, `tx_hosts`, `rx_hosts`, `conn_uids`, `mime_type`, `filename`, `extracted`, `analyzers`, `seen_bytes`, `total_bytes`, `missing_bytes`, `overflow_bytes`, `timedout`, `parent_fuid`, `file_source`, `sha256`/`sha1`/`md5`/`file_hash`), plus conditional `LogsourceCondition` rules in `build_autosoc_sigma_pipeline()` mapping `host` -> `["metadata.source_fields.host", "domain"]` for Zeek HTTP/proxy/webserver and `source` -> `"metadata.source_fields.source"` for Zeek `files`.
     - Added Suricata EVE `alert` mappings (`alert.signature`/`signature`, `alert.signature_id`/`signature_id`, `alert.category`/`signature_category`, `alert.severity`, `source_severity`, `alert.action`, `alert.gid`, `alert.rev`, `app_proto`, `flow_id`, `in_iface`, `payload_printable`, and embedded `http.*`/`tls.sni`/`dns.rrname`/`fileinfo.*`).
     - Fixed Windows Auth (`windows_event_log`: `4624`, `4625`, `4648`) mappings: mapped `SubjectUserName` explicitly to `metadata.source_fields.SubjectUserName` (instead of overwriting `TargetUserName`), mapped `ProcessName` to `["metadata.source_fields.ProcessName", "metadata.process_path", "process"]`, and added `TargetDomainName`, `SubjectDomainName`, `TargetServerName`, `TargetInfo`, `IpAddress`, `IpPort`, `WorkstationName`, `Status`, `SubStatus`, `FailureReason`, `AuthenticationPackageName`, `LogonProcessName`, `Channel`, `Provider_Name`, and `logon_type_name`.
     - Added Linux Auth (`auth`: `sudo`, `sshd`) mappings: `program`, `auth_format`, `auth_method`, `outcome`, `action`, `invalid_user`, `target_user` (`metadata.source_fields.target_user` only), `tty`, `working_directory`, `command`, `message`.
     - Expanded supported logsource scopes (`ids`, `proxy`, `webserver`, `file_change`, `file_delete`, `file_rename`; services `ssl`, `tls`, `files`, `weird`; `sudo` including `auth.logoff`) and added explicit incompatible product/service rejection (`_SERVICE_ALLOWED_PRODUCTS` raising `SigmaUnsupportedRuleError`).
  2. **Engine Isolation, Evidence Redaction & Persistence Alignment (`sigma_engine.py` & `features.py`):**
     - Enforced Zeek `log_type` isolation in `_rule_matches_logsource()` so `ssl`/`tls` and `conn` never cross-match on shared `network.connection`, tightened `sshd`/`sudo` isolation on `auth`, refined `SigmaExists` for empty collections, and ensured `EvidenceItem.value` / indicators run `redact_sensitive_text` cleanly before truncation.
     - Aligned `SigmaDetectionEngine` with DJ's `DetectionResultPipelineService` & `DetectionResultRecord`, and reconciled during Central Integration across [detection/schemas.py](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/detection/schemas.py) (`DetectionResult.rule_metadata`), `SigmaDetectionEngine.evaluate_event()`, and `to_detection_result_dto()`: `build_sigma_rule_metadata()` populates non-duplicative catalog provenance in `rule_metadata` JSONB (`{}` for non-Sigma/legacy rows), while `explanation_data` retains per-event match context (`rule_title`, `matched_fields`, `indicator_count`), and `sigma_result_to_detection_candidate(..., rule_metadata=...)` preserves title fallback automatically.
     - Refined [features.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/features.py#L266-L286) `_extract_file_extension` candidate order (`TargetFilename` / `filename` ahead of `process_path`) so Sysmon EventID 11 (`file.create`) extracts the created file's extension rather than the spawning process's `.exe` while preserving `process_path` fallback for `process.create`.
  3. **Cautious Curated Rule Expansion (`rules_sigma/`):** Added 4 verified single-event rules (9 total rules loaded with zero issues):
     - `win_sysmon_lsass_process_access.yml` (`T1003.001` — Sysmon EventID 10 LSASS access)
     - `win_sysmon_registry_run_key_persistence.yml` (`T1547.001` — Sysmon EventID 13 Run-key persistence)
     - `net_zeek_http_suspicious_payload_or_scanner.yml` (`T1071.001` — Zeek HTTP payload staging / scanner UA)
     - `lin_sudo_suspicious_privilege_shell_or_tamper.yml` (`T1548.003` — Linux `sudo` root shell / auth file tampering)
  4. **Verification Suite:** Created [test_day37_source_mappings_sigma.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day37_source_mappings_sigma.py) covering positive, negative, missing, malformed, and cross-source isolation cases across all expanded sources, `DeterministicFeatureExtractor` parity, DJ persistence alignment, and HTTP/Kafka non-activation checks; updated Day 36 rule-directory count guards from `== 5` to `>= 5` in [test_day36_feature_sigma_foundation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day36_feature_sigma_foundation.py) and [test_day36_central_integration.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day36_central_integration.py).
- **Explicit Out of Scope Preserved:** HTTP `/ingest` & Kafka ingestion auto-activation, ML scoring, behavioral rolling-window features, `time_since_last_event_from_host`, Week 7 alert deduplication, OpenAI, and roadmap/log docs.

---

## 3. Day 38 — Unified Sigma Evaluation, Sync/Async Parity & Runtime Readiness *(Implemented)*

- **Project Week / Day:** Week 6, Day 3 (Project Day 38).
- **Objective:** Eliminate duplicate/inconsistent Sigma evaluation paths behind one unified deterministic evaluation contract with complete sync/async parity, cleanly separated feature resolution, hardened fault/error normalization, and controlled read-only runtime readiness preserving disabled-by-default HTTP and Kafka ingestion behavior.
- **Pranjal Workstream Tasks Implemented:**
  1. **Unified Evaluation Contract & Eliminated Duplication ([sigma_engine.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/sigma_engine.py)):**
     - Added `SigmaEventEvaluationOutcome` (`eligible`, `ineligible_reason`, `features_resolved`, `rules_executed`, `results`, `rule_errors`) as the canonical structured single-event result alongside `SigmaBatchEvaluationOutcome`.
     - Separated Stage 1 event validation, duplicate checks, and feature resolution (`prepare_event`, validating/deep-copying precomputed 6-namespace features cleanly without re-extracting or admitting non-finite floats/`behavioral.*` keys, with safe fallback to `_feature_extractor`) from Stage 2 pure deterministic rule evaluation (`_evaluate_prepared`).
     - Eliminated double `_prepare_event` invocation inside `evaluate_batch()` and routed `evaluate_event_outcome`, `evaluate_event_outcome_async`, `evaluate_event`, `evaluate_batch`, `evaluate_batch_async`, and `DetectionEngineProtocol.evaluate()` through the exact same internal preparation and per-rule evaluation path.
  2. **Fault Isolation, Type/AST Safety & Metadata Consistency:**
     - Fixed single-field leaf rule validation in `_rule_entries` to accept `ConditionFieldEqualsValueExpression` and `ConditionValueExpression` alongside `ConditionItem`; isolated malformed/invalid rule entries (`_InvalidRuleEntry` / `invalid_rule_errors`) and per-rule evaluation/assembly exceptions inside normalized `DetectionRuleErrorSummary` outputs without leaking raw exception strings or sensitive secrets.
     - Rejected non-finite floats (`NaN`/`Inf`) in numeric matching and precomputed features, extended nested keyword traversal in `_collect_keyword_targets` for structured `source_fields`, and scrubbed non-string/list values in `_sanitize_evidence_value()`.
     - Added aware UTC `datetime` parity in [features.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/features.py) (`_parse_strict_utc_timestamp`) while preserving naive timestamp rejection and all 6 canonical feature namespaces (`categorical`, `network`, `process`, `file`, `dns`, `temporal`).
     - Verified complete sync/async parity across all 5 sources preserving non-duplicative `rule_metadata` vs `explanation_data`, evidence redaction, and `sigma_result_to_detection_candidate` conversion.
  3. **Controlled Read-Only Runtime Readiness ([sigma_pipeline.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/sigma_pipeline.py) & [sigma_engine.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/sigma_engine.py)):**
     - Exported canonical `DEFAULT_SIGMA_RULES_DIR` (`= DEFAULT_RULES_DIR` from `sigma_config.py`) and added hardened `SigmaDetectionEngine.from_directory()` returning `(SigmaDetectionEngine, SigmaLoadReport)` with blank-path/containment/bounds forwarding (`integration/day38`) without auto-activating HTTP `/ingest` (`IngestionService.ingest_envelope(..., detection_hook=None)`) or Kafka (`KafkaIngestionBridge(..., detection_hook=None)`) runtime hooks.
  4. **Verification Suite ([test_day38_sigma_unified_evaluation.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day38_sigma_unified_evaluation.py) & `test_day38_central_integration.py`):** Verified unified outcomes, sync/async parity, feature extraction separation/fault tolerance, invalid rule & secret-safe exception isolation, cross-source isolation across all 5 sources and 9 curated rules, `rule_metadata` vs `explanation_data` preservation, disabled-by-default runtime boundaries, and opt-in HTTP/Kafka fault-isolated hook readiness.
- **Explicit Out of Scope Preserved:** Auto-activating Sigma detection in HTTP/Kafka ingestion, competing config/Settings classes, ML scoring, behavioral rolling-window features, `temporal.time_since_last_event_from_host`, Week 7 alerting/incidents, OpenAI integration, and `ChangeLog.md`/`Decisions.md`/`Flow.md`.

---

## 4. Day 39 — High-Confidence Windows Sigma Rule Curation Batch 1: T1059 & T1218 *(Implemented)*

- **Project Week / Day:** Week 6, Day 4 (Project Day 39).
- **Objective:** Curate, calibrate, and validate the first controlled Sigma rule batch covering Windows command/scripting execution (`T1059.*`) and system binary proxy execution (`T1218.*`) on top of the Day 38 unified evaluation engine without changing runtime activation or weakening bounds.
- **Collection Summary:** Expanded curated YAML rules in [rules_sigma](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma) from `9` baseline rules to `21` validated rules (`+12` new Day 39 rules: `6` under `T1059.*`, `6` under `T1218.*`), zero loader issues, `DEFAULT_SIGMA_MAX_RULES = 64` preserved, runtime `SIGMA_DETECTION_ENABLED = False` preserved.
- **Day 39 Curated Rule Calibration Catalog (`rule_id` prefix `6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d`):**
  1. `3001` — [win_powershell_download_cradle_execution.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_powershell_download_cradle_execution.yml) (`high`, `TA0002` / `T1059.001`):
     - *Purpose & Match:* Detects `powershell.exe` / `pwsh.exe` web download cradles (`Net.WebClient`, `DownloadString`, `DownloadFile`, `Start-BitsTransfer`, `XMLHTTP`, or `Invoke-WebRequest`/`Invoke-RestMethod`/`iwr`/`irm` paired with `IEX`/`Invoke-Expression` + `http://`/`https://`).
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Benigns (`Get-Service`, plain `Invoke-WebRequest ... -OutFile` without execution) do not match; internal deployment bootstrap scripts using remote download-and-execute cradles may require path/host exceptions.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  2. `3002` — [win_powershell_amsi_bypass_or_hidden_exec.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_powershell_amsi_bypass_or_hidden_exec.yml) (`high`, `TA0002`, `TA0005` / `T1059.001`, `T1562.001`):
     - *Purpose & Match:* Detects AMSI/Defender bypass constructs (`AmsiUtils`, `amsiInitFailed`, `AmsiScanBuffer`, `DisableRealtimeMonitoring`, `[Ref].Assembly.GetType`) or hidden window + execution-policy bypass combined with remote/staging payload indicators.
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Plain `-ExecutionPolicy Bypass -File "C:\Program Files\..."` or `-WindowStyle Hidden -Command Get-Date` without bypass/staging pairing stays clean; authorized security validation tools running from `ProgramData` can trigger.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  3. `3003` — [win_powershell_script_from_staging_dir.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_powershell_script_from_staging_dir.yml) (`medium`, `TA0002` / `T1059.001`):
     - *Purpose & Match:* Detects `powershell.exe` / `pwsh.exe` executing `.ps1`/`.psm1` scripts from user-writable staging directories (`\Users\Public\`, `\AppData\Local\Temp\`, `\AppData\Roaming\`, `\ProgramData\`, `C:\Temp\`, `\Downloads\`).
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Scripts under `\Program Files\` or standard `-Command` admin tasks stay clean; temporary installer helpers unpacked to `Temp` can trigger.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  4. `3004` — [win_cmd_suspicious_interpreter_patterns.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_cmd_suspicious_interpreter_patterns.yml) (`medium`, `TA0002` / `T1059.003`):
     - *Purpose & Match:* Detects `cmd.exe` chaining sub-execs/redirections with staging directories/URLs or using delayed environment-variable expansion (`/v:on` + `set ` + `!`).
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Standard `cmd.exe /c whoami` and `cmd.exe /c dir` stay clean; complex CI/developer batch wrappers using delayed expansion or temp redirections may trigger.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  5. `3005` — [win_vbscript_wscript_cscript_suspicious_exec.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_vbscript_wscript_cscript_suspicious_exec.yml) (`high`, `TA0002` / `T1059.005`):
     - *Purpose & Match:* Detects `wscript.exe`/`cscript.exe` running `.vbs`/`.vbe`/`.wsf`/`.wsh` scripts in staging/UNC paths or via `//E:vbscript`.
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Standard `C:\Windows\System32\slmgr.vbs` or `\Program Files\` scripts stay clean; legacy enterprise UNC logon scripts may require share allowlisting.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  6. `3006` — [win_jscript_suspicious_execution.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_jscript_suspicious_execution.yml) (`high`, `TA0002` / `T1059.007`):
     - *Purpose & Match:* Detects `wscript.exe`/`cscript.exe` executing `.js`/`.jse` payloads from staging/UNC directories or via `//E:jscript` engine flags.
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Scripts under `\Program Files\` stay clean; rare administrative JScript runners executed from Temp paths may trigger.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  7. `3007` — [win_lolbin_hh_chm_execution.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_lolbin_hh_chm_execution.yml) (`high`, `TA0005` / `T1218.001`):
     - *Purpose & Match:* Detects `hh.exe` opening remote HTTP/HTTPS URLs (`http://`, `https://`, `mk:@MSITStore:http`) or `.chm` files from staging paths.
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Built-in Windows Help (`C:\Windows\Help\...`) and vendor Program Files manuals stay clean; user-opened `.chm` manuals from Downloads can trigger.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  8. `3008` — [win_lolbin_cmstp_inf_execution.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_lolbin_cmstp_inf_execution.yml) (`high`, `TA0005` / `T1218.003`):
     - *Purpose & Match:* Detects `cmstp.exe` silent/install switches (`/s`, `/ni`, `/au`) targeting `.inf` scripts.
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Help/profile `.cmp` invocations stay clean; sanctioned unattended VPN `.inf` installs may require tuning.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  9. `3009` — [win_lolbin_installutil_bypass.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_lolbin_installutil_bypass.yml) (`high`, `TA0005` / `T1218.004`):
     - *Purpose & Match:* Detects `InstallUtil.exe` invoking suppressed logging (`/logfile= /LogToConsole=false`) or `/u` uninstall proxy switches with staging paths.
     - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
     - *Benign Exclusions & False Positives:* Standard service installations in `\Program Files\` stay clean; developer service installers suppressing console logs can trigger.
     - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  10. `3010` — [win_lolbin_msiexec_remote_package.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_lolbin_msiexec_remote_package.yml) (`high`, `TA0005` / `T1218.007`):
      - *Purpose & Match:* Detects `msiexec.exe` `/i`, `/package`, or `/a` installing packages from HTTP/HTTPS/FTP URLs or remote UNC paths.
      - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
      - *Benign Exclusions & False Positives:* Local `.msi` installations and GUID `/x` uninstalls stay clean; enterprise distribution shares via UNC paths may require share allowlisting.
      - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  11. `3011` — [win_lolbin_regasm_regsvcs_proxy.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_lolbin_regasm_regsvcs_proxy.yml) (`high`, `TA0005` / `T1218.009`):
      - *Purpose & Match:* Detects `regasm.exe` / `regsvcs.exe` loading `.dll`/`.exe`/`.tlb` assemblies from staging directories while excluding `\Program Files\` and `\Windows\Microsoft.NET\`.
      - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
      - *Benign Exclusions & False Positives:* Program Files / Framework `.NET` COM registrations stay clean; local developer builds registering COM assemblies inside Temp may trigger.
      - *Calibration Status:* Calibrated (`2` positive, `2` benign-negative, sync/async parity verified).
  12. `3012` — [win_lolbin_rundll32_suspicious_export.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_lolbin_rundll32_suspicious_export.yml) (`high`, `TA0005` / `T1218.011`):
      - *Purpose & Match:* Detects `rundll32.exe` invoking proxy exports (`url.dll,FileProtocolHandler`, `url.dll,OpenURL`, `pcwutl.dll,LaunchApplication`, `advpack.dll`/`ieadvpack.dll LaunchINFSection`, `shdocvw.dll,OpenURL`, `zipfldr.dll,RouteTheCall`) or staging `.dll` execution while excluding `Control_RunDLL` and Day 36 `comsvcs`/`javascript:`/`mshtml` overlaps.
      - *Telemetry Required:* `category: process_creation`, `product: windows`; fields `Image`, `CommandLine`.
      - *Benign Exclusions & False Positives:* Standard `Control_RunDLL`, `LockWorkStation`, and Day 36 `comsvcs`/`javascript:` fixtures stay isolated; Explorer protocol handlers can trigger.
      - *Calibration Status:* Calibrated (`2` positive, `3` benign-negative, sync/async parity verified).
- **Verification & Regression Guards:** Added [test_day39_sigma_exec_lolbin_rules.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day39_sigma_exec_lolbin_rules.py) (`14` test cases) and relaxed stale hardcoded `== 9` baseline assertions to `>= 9` across Day 37–38 test files while preserving Day 38 UUID subset checks and uniqueness guarantees.
- **Explicit Out of Scope Preserved:** ML detection, behavioral/rolling-window features, `temporal.time_since_last_event_from_host`, runtime Sigma activation, HTTP/Kafka hook changes, DJ API endpoints, Shreyash UI, and `ChangeLog.md`/`Decisions.md`/`Flow.md`.

---

## 5. Day 40 — Curated Sigma Rule Batch 2: T1055, T1003 & Windows Persistence *(Implemented)*

- **Project Week / Day:** Week 6, Day 5 (Project Day 40).
- **Objective:** Expand the curated Sigma catalog with a second high-signal batch targeting `T1055` Process Injection, `T1003` OS Credential Dumping, and Windows Persistence (Sysmon Registry EventIDs 12/13 and scheduled tasks/services), while keeping runtime detection disabled (`SIGMA_DETECTION_ENABLED = False`) and adhering strictly to supported AutoSOC logsources and `AUTOSOC_SIGMA_FIELD_MAP`.
- **Collection Summary:** Expanded curated YAML rules in [rules_sigma](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma) from `21` to `31` validated `experimental` rules (`+10` new Day 40 rules: `3` `T1055.*`, `3` `T1003.*`, `4` Windows persistence rules), zero loader issues, zero duplicate UUIDs, `DEFAULT_SIGMA_MAX_RULES = 64` preserved, runtime hooks `None`.
- **Day 40 Curated Rule Calibration Catalog (`rule_id` prefix `6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d`):**
  1. `4001` — [win_sysmon_remote_thread_injection.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_sysmon_remote_thread_injection.yml) (`high`, `TA0004`, `TA0005` / `T1055`, `T1055.001`):
     - *Purpose & Telemetry:* Detects Sysmon EventID `8` (`CreateRemoteThread`, `product: windows, service: sysmon`) targeting high-value host/system binaries or originating from interpreters/staging directories while excluding OS system sources (`csrss.exe`, `wininit.exe`, `services.exe`, `svchost.exe`, `MsMpEng.exe`). Uses mapped `EventID`, `SourceImage`, `TargetImage`.
     - *False Positives & Status:* Accessibility/compatibility shims or EDR helpers injecting remote threads; calibrated (`2` positive, `3` benign-negative/boundary fixtures).
  2. `4002` — [win_sysmon_process_access_injection.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_sysmon_process_access_injection.yml) (`high`, `TA0004`, `TA0005` / `T1055`, `T1055.002`):
     - *Purpose & Telemetry:* Detects Sysmon EventID `10` (`category: process_access, product: windows, service: sysmon`) process-injection `GrantedAccess` masks targeting host/browser/system processes or `UNKNOWN(` unbacked `CallTrace` frames while excluding `\lsass.exe` (deferred to baseline `2001`) and trusted OS/security tools.
     - *False Positives & Status:* Debuggers/IDEs attaching with write/thread flags; calibrated (`2` positive, `3` benign-negative/boundary fixtures).
  3. `4003` — [win_proc_hollowing_suspended_inject_cli.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_proc_hollowing_suspended_inject_cli.yml) (`high`, `TA0004`, `TA0005` / `T1055`, `T1055.012`):
     - *Purpose & Telemetry:* Detects explicit Win32 process-hollowing/memory-injection API sequences (`VirtualAllocEx`, `NtUnmapViewOfSection`, `VirtualAlloc` + `WriteProcessMemory`, `CREATE_SUSPENDED` + `SetThreadContext`, `Invoke-ReflectivePEInjection`) in `process_creation` `CommandLine`.
     - *False Positives & Status:* Red-team drills or low-level P/Invoke debuggers; calibrated (`2` positive, `3` benign-negative/boundary fixtures).
  4. `4004` — [win_cred_sam_system_security_hive_dump.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_cred_sam_system_security_hive_dump.yml) (`critical`, `TA0006` / `T1003`, `T1003.002`, `T1003.003`):
     - *Purpose & Telemetry:* Detects `reg.exe save/export` targeting `SYSTEM`/`SECURITY` hives, `vssadmin create shadow`, `esentutl /y /vss`, or `HarddiskVolumeShadowCopy` NTDS/SAM extraction (`category: process_creation, product: windows`, distinct from baseline `1005` `reg save hklm\sam`).
     - *False Positives & Status:* Bare-metal VSS backup utilities; calibrated (`2` positive, `3` benign-negative fixtures).
  5. `4005` — [win_cred_lsass_dcsync_dump_tools.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_cred_lsass_dcsync_dump_tools.yml) (`critical`, `TA0006` / `T1003`, `T1003.001`, `T1003.006`):
     - *Purpose & Telemetry:* Detects Mimikatz/DCSync (`sekurlsa::`, `lsadump::`), `secretsdump`, dedicated dump binaries (`nanodump`, `pypykatz`, `handlekatz`, `safetykatz`, `dumpert`), and `SQLDumper`/`rdrleakdiag`/`createdump` LSASS full-dump flags (`process_creation`).
     - *False Positives & Status:* Authorized LSASS memory capture drills; calibrated (`2` positive, `3` benign-negative fixtures).
  6. `4006` — [win_cred_vault_dpapi_lsa_secrets.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_cred_vault_dpapi_lsa_secrets.yml) (`high`, `TA0006` / `T1003.004`, `T1555.004`):
     - *Purpose & Telemetry:* Detects `vaultcmd /listcreds`, `dpapi::`/`CryptUnprotectData`, and `reg.exe` queries/exports against `HKLM\SECURITY\Policy\Secrets`, `HKLM\SECURITY\Cache`, or `UseLogonCredential` (`process_creation`).
     - *False Positives & Status:* Security baseline scripts auditing WDigest configuration; calibrated (`2` positive, `3` benign-negative fixtures).
  7. `4007` — [win_sysmon_registry_ifeo_winlogon_com_persistence.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_sysmon_registry_ifeo_winlogon_com_persistence.yml) (`high`, `TA0003`, `TA0004` / `T1546.012`, `T1546.015`, `T1547.004`):
     - *Purpose & Telemetry:* Detects Sysmon EventID `13` (`category: registry_set, product: windows, service: sysmon`) modifying IFEO/SilentProcessExit `Debugger`/`MonitorProcess`, suspicious Winlogon `Userinit`/`Shell`, staging COM `InprocServer32` hijacks, or `AppInit_DLLs` (excluding baseline `2002` `Run` keys and standard trailing-comma `userinit.exe,`).
     - *False Positives & Status:* Developer-registered IFEO debugger hooks; calibrated (`2` positive, `3` benign-negative/boundary fixtures).
  8. `4008` — [win_sysmon_registry_persistence_key_create.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_sysmon_registry_persistence_key_create.yml) (`medium`, `TA0003` / `T1547.001`, `T1543.003`, `T1546.012`):
     - *Purpose & Telemetry:* Detects Sysmon EventID `12` (`CreateKey`, `category: registry_add, product: windows, service: sysmon`) creating persistence keys (`Run`/`RunOnce`, `IFEO`, `SilentProcessExit`, `Services`, `UserInitMprLogonScript`) from non-installer processes (`TrustedInstaller`, `msiexec`, `services`, `svchost` excluded).
     - *False Positives & Status:* Manual administrative `reg.exe`/PowerShell provisioning of services outside MSI installers; calibrated (`2` positive, `3` benign-negative/boundary fixtures).
  9. `4009` — [win_schtasks_suspicious_persistence_creation.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_schtasks_suspicious_persistence_creation.yml) (`high`, `TA0002`, `TA0003`, `TA0004` / `T1053.005`):
     - *Purpose & Telemetry:* Detects `schtasks.exe /create|/change` scheduling scripts/LOLBINs, staging paths, URLs, or `SYSTEM` execution (`process_creation`), keeping `/query`, `/delete`, and standard `Program Files` daily tasks clean.
     - *False Positives & Status:* Enterprise provisioning automation creating `SYSTEM` PowerShell scheduled tasks; calibrated (`2` positive, `3` benign-negative fixtures).
  10. `4010` — [win_service_or_wmi_persistence_creation.yml](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules_sigma/win_service_or_wmi_persistence_creation.yml) (`high`, `TA0003`, `TA0004` / `T1543.003`, `T1546.003`):
      - *Purpose & Telemetry:* Detects `sc.exe create/config` setting `binPath` to `cmd.exe`/`%comspec%`/LOLBIN/staging executables (avoiding false substring hits on paths containing `cmd` such as `AcmeCmdTools`) and WMI `CommandLineEventConsumer`/`__FilterToConsumerBinding` persistence (`process_creation`).
      - *False Positives & Status:* Automated telemetry deployments registering WMI event consumers; calibrated (`2` positive, `3` benign-negative fixtures).
- **Verification & Regression Guards:** Added [test_day40_sigma_batch2_rules.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day40_sigma_batch2_rules.py) (`12` test cases: strict `31`-rule load & `SigmaCatalogService` verification, `20` positive + `30` benign-negative/boundary fixtures across all `10` rules, sync/async parity, `DetectionResult` persistence/API serialization, secret redaction, and runtime-disabled invariants) and updated brittle exact-count assertions in [test_day39_sigma_exec_lolbin_rules.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day39_sigma_exec_lolbin_rules.py) (`== 21` -> `>= 21`) and [test_day39_detection_results_sigma_api.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day39_detection_results_sigma_api.py) (`critical` count `== 1` -> dynamic Windows+critical invariant).

---

## 6. Days 41–42 — Advisory Week 6 Roadmap *(Planned — Not Implemented)*

### Day 41 (Week 6, Day 6) — Curated DNS/Network Sigma Rules (`T1071.004`) & False-Positive Calibration *(Advisory)*
- **Objective:** Curate network and DNS Sigma rules (`T1071.004` tunneling/DGA/unusual TXT/NULL queries, suspicious outbound ports, Suricata/Zeek high-signal indicators) utilizing `EventFeatures` (`dns.domain_entropy`, `dns.subdomain_count`, `network.is_external_to_internal`, `network.dst_port_suspicious`) and execute benign telemetry calibration.
- **Planned Files:** `backend/app/detection/rules_sigma/*.yml`, `backend/tests/test_day41_sigma_network_dns_fp.py`.
- **Dependencies / Coordination:** Coordinate suspicious-port / internal-CIDR config settings with DJ's `Settings`.
- **Acceptance Criteria:** Complete curated Sigma set reaches 20–50 validated rules; benign corporate Windows/Zeek/Suricata replay corpus produces zero false positives on tuned rules; deterministic rule execution latency remains bounded.
- **Verification Approach:** Batch positive/negative replay benchmarks + adversarial malformed/corrupt-event safety suite.
- **Out of Scope:** Supervised/unsupervised ML training or scoring, live external TI lookups.

### Day 42 (Week 6, Day 7) — Week 6 Detection Sign-Off & Live End-to-End Verification *(Advisory)*
- **Objective:** Execute full Week 6 verification (feature extraction unit tests, full per-rule Sigma positive/negative matrix, `DetectionResult` contract tests, live PostgreSQL end-to-end ingestion -> normalization -> feature extraction -> Sigma evaluation -> detection persistence verification, plus Week 7 Alert handoff readiness assessment).
- **Planned Files:** `backend/tests/test_day42_week6_verification.py`, verification closeout updates in `Week6_Pranjal_Daily_Plan.md`.
- **Dependencies / Coordination:** Coordinate full-stack verification with DJ's PostgreSQL detection persistence & `/api/v1/detections` and Shreyash's detection dashboard rendering.
- **Acceptance Criteria:** Full backend test suite, `compileall`, `git diff --check`, and live PostgreSQL detection round trips pass with zero failures or weakened security controls; `DetectionResult` outputs ready for Week 7 Alert deduplication (`sha256(detector_id + host + floor(timestamp / dedup_window_seconds))`).
- **Verification Approach:** Isolated + full pytest suites against live Docker Compose services (`postgres`, `redis`, `kafka`).
- **Out of Scope:** Week 7 alert deduplication implementation, incident grouping, ML models, LLM agent triage.
