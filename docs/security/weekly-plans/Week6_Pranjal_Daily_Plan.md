# AutoSOC — Week 6 Daily Implementation Plan (Pranjal)

**Owner:** Pranjal (Cybersecurity Data Processing, Feature Extraction & Threat-Detection Engineering)  
**Roadmap Position:** Phase 2 — Security Data Layer | Week 6: Feature Extraction and Detection  
**Authoritative References:** [phase2-implementation-plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/phase2-implementation-plan.md#L203-L303), [security-data-contract.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/security-data-contract.md#L322-L478), [detection-pipeline.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/detection-pipeline.md#L199-L260), [Week5_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week5_Pranjal_Daily_Plan.md)  
**Verified Baseline:** `develop` (`56087d6`, integrating `origin/integration/day35` `5d89dfc`, `PIPELINE_VERSION == "0.2.1"`)  
**Branch:** `feature/pranjal/day36`  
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

## 2. Days 37–42 — Advisory Week 6 Roadmap *(Planned — Not Implemented)*

### Day 37 (Week 6, Day 2) — Feature Extraction & Sigma Field-Mapping Expansion *(Advisory)*
- **Objective:** Extend `sigma_pipeline.py` field/logsource coverage across Sysmon EventID 10 (`process_access`: `TargetImage`, `GrantedAccess`), EventID 11 (`file_event`), EventID 12/13 (`registry_event`), Zeek HTTP/SSL/Files, Suricata EVE alerts, Windows Security (`4624`/`4625`/`4648`), and Linux `sudo`/`sshd`.
- **Planned Files:** `backend/app/detection/sigma_pipeline.py`, `backend/app/events/features.py` (refinements if needed), `backend/tests/test_day37_sigma_field_mappings.py`.
- **Dependencies / Coordination:** Confirm any new `DetectionResult` storage fields (`detector_type`, `mitre_techniques`, `evidence`, `feature_snapshot`) with DJ before DJ writes Week 6 DB migrations (`detection_results`).
- **Acceptance Criteria:** Multi-source Sigma logsource mappings resolve cleanly across Windows, Sysmon, Zeek, Suricata, and Linux Auth fixtures without altering `NormalizedSecurityEvent` v0.2.1.
- **Verification Approach:** Unit mapping + modifier coverage tests (`|re`, `|all`, `|startswith`, `|endswith`, `|base64offset`, `|cidr`, numeric compare) across real normalized telemetry from all 5 sources.
- **Out of Scope:** Live DB schema edits (DJ-owned), ML models, behavioral aggregations.

### Day 38 (Week 6, Day 3) — Detection Engine Convergence & Read-Only Rule Registry Integration *(Advisory)*
- **Objective:** Coordinate unifying `SigmaDetectionEngine` execution alongside DJ's `DetectionService` / `RuleRegistry` workflow so stored normalized events can be evaluated by both deterministic Day 28 threshold rules and Week 6 Sigma YAML rules cleanly.
- **Planned Files:** `backend/app/detection/sigma_engine.py`, `backend/app/detection/rules.py` / `engine.py` coordination, `backend/tests/test_day38_detection_integration.py`.
- **Dependencies / Coordination:** Requires DJ's backend detection persistence alignment (`DetectionResult` / `detection_results` or extended `detections` storage) and read-only rule directory configuration in `config.py`.
- **Acceptance Criteria:** Deterministic rule execution cleanly produces `DetectionResult` + persisted findings with zero cross-rule crashes, strict duplicate suppression, and full evidence provenance.
- **Verification Approach:** Service-level + DB integration tests verifying `DetectionEvaluationResponse` and `DetectionResult` contract parity.
- **Out of Scope:** Alert deduplication / Redis alerting (`Week 7`), UI components (`Shreyash`).

### Day 39 (Week 6, Day 4) — High-Confidence Windows Sigma Rule Curation Batch 1: T1059 & T1218 *(Advisory)*
- **Objective:** Expand high-confidence curated Sigma YAML rules toward the Week 6 target (20–50 rules), focusing on Execution (`T1059.*`: PowerShell download cradles, obfuscation, `cmd.exe`, `wscript`/`cscript`) and Defense Evasion / LOLBIN abuse (`T1218.*`: `mshta`, `certutil`, `regsvr32`, `rundll32`, `bitsadmin`, `msbuild`, `installutil`).
- **Planned Files:** `backend/app/detection/rules_sigma/*.yml`, `backend/tests/test_day39_sigma_exec_lolbin_rules.py`.
- **Dependencies / Coordination:** Confirm any rule metadata fields required by DJ's rule listing endpoint and Shreyash's detection detail views.
- **Acceptance Criteria:** Every curated YAML rule has valid UUID `id`, MITRE tags, `level`, `falsepositives`, >=1 true-positive normalized fixture, and >=1 realistic benign negative control with zero false positives.
- **Verification Approach:** Automated per-rule parameterized pytest matrix validating YAML parsing + positive/negative Sysmon replay.
- **Out of Scope:** Behavioral/frequency alerts, uncurated bulk Sigma repo dumps without false-positive testing.

### Day 40 (Week 6, Day 5) — Curated Sigma Rule Curation Batch 2: T1055, T1003 & Persistence *(Advisory)*
- **Objective:** Curate high-confidence rules for Process Injection / Parent-Child anomalies (`T1055.*`, Sysmon EventID 8/10/1), Credential Access (`T1003.*`: LSASS access, SAM/NTDS dumping, Kerberoasting indicators), and Windows Persistence (`EventID 12/13` Run keys, scheduled tasks `schtasks.exe`).
- **Planned Files:** `backend/app/detection/rules_sigma/*.yml`, `backend/tests/test_day40_sigma_cred_inj_rules.py`.
- **Dependencies / Coordination:** Ensure Sysmon EventID 10 (`TargetImage`, `GrantedAccess`, `CallTrace`) and EventID 12/13 (`TargetObject`) fields remain stable in `metadata.source_fields`.
- **Acceptance Criteria:** 100% of curated credential/injection/persistence rules pass positive detection, benign baseline exclusion, and redacted command-line compatibility checks.
- **Verification Approach:** Normalized Sysmon EventID 1/8/10/12/13 end-to-end replay suite with MITRE ATT&CK assertion matrix.
- **Out of Scope:** Multi-event correlation (`Week 7+`), automated endpoint response actions.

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
