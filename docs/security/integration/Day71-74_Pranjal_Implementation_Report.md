# AutoSOC — Days 71–74 Implementation & Security Validation Report

- **Developer / Role:** Pranjal *(Cybersecurity Pipeline, Detection Engineering, Threat Intelligence, IOC Processing, MITRE ATT&CK Mapping, Adversarial Testing & Evaluation)*
- **Project / Roadmap Window:** AutoSOC — Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting | **Phase 3 (Week 11, Days 71–74)** *(Phase 3 ends Day 77; Phase 4 begins Day 78)*
- **Repository Baseline & HEAD:** `develop...origin/develop` @ `4107d74646e52aa21c36ddc4b1078c5dc9eb08cf` (`merge: integrate AutoSOC Day 69-70`)
- **Report Date (UTC):** `2026-12-14T10:30Z`
- **Final Status:** **`COMPLETED_WITH_DOCUMENTED_LIMITATIONS`**

> [!IMPORTANT]
> Every finding, schema invariant, metric, and command result in this report was reproduced directly against the current repository, live isolated PostgreSQL DBs (`001`–`012`), live Redis (`:6379`), live Qdrant (`:6333`), live Kafka (`:9092`), and live Ollama (`127.0.0.1:11434`, `all-minilm:latest` `384d`). Zero tracked files, zero DJ/Shreyash files, zero SQL migrations (`001`–`012`), and zero protected governance files (`ChangeLog.md`, `Decisions.md`, `Flow.md`) were modified, and no Phase 4+ functionality was introduced.

---

## 1. Executive Summary

- **Day 71 (Detection Pipeline Audit — `COMPLETE`):** Independently reproduced the Pipeline A (`POST /api/v1/detections/evaluate` -> `detections`) vs. Pipeline B (`detection_results` -> `AlertService` -> `alerts` -> `IncidentService` -> `incidents`) disconnection against live PostgreSQL. Verified controlled synthetic Linux `sshd` brute-force sequences persist `DET-AUTH-001` and `DET-AUTH-002` into `detections` with exact 5-event `auth.failure` provenance while leaving `detection_results`, `alerts`, `alert_detection_links`, `incidents`, and `incident_alerts` empty (`0` rows). Also demonstrated why existing Sigma auth YAML rules (`auth_cross_external_priv_or_bruteforce_spray.yml`) do not fire on ordinary non-privileged `sshd` brute-force targets, whereas single external `root` failures fire Sigma without a 5-event threshold.
- **Day 72 (Detection Bridge Security Validation — `COMPLETE_WITH_DEPENDENCY_ON_DJ`):** Validated the full `DetectionRecord -> DetectionResult -> Alert -> Incident` contract matrix in `backend/tests/test_day71_74_detection_bridge_tenant_ti_security.py` without introducing a competing runtime orchestrator. Verified deterministic rule `DetectorTypeEnum.CORRELATION` compatibility under PostgreSQL `CHECK` constraints, `confidence == 1.0` non-fabrication enforcement, non-empty `detector_version`, evidence-reference integrity, sentinel/ambiguous multi-host rejection, dual-rule Alert separation + shared `rule_family="det-auth"` single-Incident grouping (`2` Alerts -> `1` Incident), replay idempotency, Alert/Incident failure isolation preserving `detections` & `detection_results`, and default-off feature flags.
- **Day 73 (Tenant Isolation & Security Hardening Audit — `COMPLETE_WITH_SCHEMA_LIMITATIONS`):** Independently reproduced Phase 2 tenant-isolation schema/API/Kafka gaps across all `12` Phase 2 tables (`raw_event_envelopes` through `incidents`), `QueryParams`, `/api/v1/detections*` routes (lacking RBAC dependencies), and `dedup_hash`/`grouping_key` collision on shared hosts, while verifying strict Phase 3 tenant enforcement (`403` missing tenant, `422` spoofed tenant, `401`/`403` on staged `AUTH_ENFORCE_EVENT_ROUTES=True`, Kafka extra-key DLQ rejection, live Qdrant & Ollama cross-tenant retrieval isolation, and `ReadOnlyThreatCorrelationService` isolation).
- **Day 74 (TI / IOC / STIX / MITRE / Prompt-Injection / 72-Doc Live Benchmark — `COMPLETE`):** Confirmed all original Phase 3 capabilities remain healthy, passing our expanded Day 71–74 test suite (`5/5`), the live `72`-document `all-minilm:latest` neural calibration benchmark (`P@1=1.0`, `P@3=0.9697`, `R@3=1.0`, `MRR=1.0`, `0` cross-tenant/lifecycle/untrusted leaks), and `132/133` checks in the 14-file Phase 2 + Phase 3 security sweep (the single pre-existing fail in both `test_day46` and `test_day67_68_auth_contract_and_security_matrix` is caused solely by root `.env` setting `AUTH_JWT_SECRET` on this host rather than unconfigured defaults).

---

## 2. Actual Branch and Git State (`STATIC`)

| Check | Observed State |
|---|---|
| **Branch & Tracking** | `develop...origin/develop` |
| **Current `HEAD`** | `4107d74646e52aa21c36ddc4b1078c5dc9eb08cf` (`merge: integrate AutoSOC Day 69-70`) |
| **Preceding Non-Merge Commit** | `75f6688` (`added threat and demo`: added `AutoSOC_Phase3_Demonstration_Guide.md` & `autosoc_failed_login_demo.py`) |
| **Staged / Tracked Diffs** | `0` modified or staged files (`git diff --stat` empty, `git diff --cached --stat` empty) |
| **Untracked Deliverables Added** | [test_day71_74_detection_bridge_tenant_ti_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day71_74_detection_bridge_tenant_ti_security.py) & [Day71-74_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day71-74_Pranjal_Implementation_Report.md) |
| **Governance & Migrations** | `0` diffs to `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/db/migrations/001..012*.sql`, DJ files, or Shreyash files; zero commits/pushes/merges |

---

## 3. Baseline Findings (`STATIC` + `ENV`)

- **Codebase Default Flags (`Settings(_env_file=None)`):**
  - `SIGMA_DETECTION_ENABLED = False`
  - `WEEK7_ALERT_ORCHESTRATION_ENABLED = False`
  - `AUTH_ENFORCE_EVENT_ROUTES = False`
  - `TI_ENABLED = False` (`TI_FEED_INGESTION_ENABLED = False`)
  - `KNOWLEDGE_RAG_ENABLED = False`
  - `LLM_ENABLED = False`
- **Host `.env` Runtime Posture Finding (`ENV-71-01`):** Root `.env` on this workstation sets `TI_ENABLED=True` with offline `TI_PROVIDERS="autosoc.mock_ti_fixture"` (`TI_FEED_INGESTION_ENABLED=False`), `AUTH_JWT_SECRET`, and `AUTH_BOOTSTRAP_USERS_JSON` (to support `autosoc_failed_login_demo.py`), while keeping `SIGMA_DETECTION_ENABLED=False`, `WEEK7_ALERT_ORCHESTRATION_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, and `LLM_ENABLED=False`. Because `Settings()` reads root `.env`, pre-existing tests expecting `get_token_verifier() is None` (`test_day46_config_defaults_and_unmounted_production_routes` and `test_day67_68_auth_contract_and_security_matrix`) fail against live `.env` unless run without `AUTH_JWT_SECRET`.
- **Mounted Baseline Invariants:** `44` OpenAPI paths (`main:app`), `12` PostgreSQL SQL migrations (`001`–`012`), `12` ORM tables (`Base.metadata.tables`), MITRE offline catalog bounded at `14` tactics / `64` techniques, and `RAGQueryRequest.min_score` default = `None`.

---

## 4. Detection Pipeline Audit (`Day 71`, `LIVE_POSTGRES`)

Reproduced inside `test_day71_controlled_auth_burst_pipeline_audit_and_orchestration_gap`:

1. **Ingestion, Normalization & Enrichment:** Ingested `5` synthetic RFC 5737 `sshd` failure lines (`198.51.100.42`, `host="demo-auth-host"`, `user="demo_target_user"`) followed by `1` accepted login within `< 300s`. Verified `6` `RawEventEnvelope` rows and `6` `NormalizedEvent` rows persisted with `event_category="auth"`, exact `event_type` classification (`"auth.failure"` x5, `"auth.logon"` x1), `normalization_status="normalized"`, and `EventEnrichment` (`status="enriched"`).
2. **Pipeline A Execution (`POST /api/v1/detections/evaluate`):** Evaluated `5` eligible `auth.failure` events (`evaluated_events=5`), generating and persisting **`2` `detections` rows**: `DET-AUTH-001` (`source_ip`) and `DET-AUTH-002` (`user`), each with `severity=3`, `matched_event_count=5`, identical `5`-element `evidence_event_ids`, and `5` `DetectionEvidenceRef` items (`event_type="auth.failure"`), excluding the `auth.logon` event.
3. **Orchestration Disconnection Proof:** Immediately querying PostgreSQL downstream tables confirmed:
   - `detection_results`: **`0`**
   - `alerts`: **`0`**
   - `alert_detection_links`: **`0`**
   - `incidents`: **`0`**
   - `incident_alerts`: **`0`**
4. **Structural Database & Contract Blockers Observed for Bridging:**
   - `AlertRecord.latest_detection_result_id` and `AlertDetectionLinkRecord.detection_result_id` both declare `FOREIGN KEY (...) REFERENCES detection_results(detection_id) ON DELETE RESTRICT`, and `DetectionResultRecord` declares `NOT NULL` FKs (`normalized_event_row_id` -> `normalized_events.id`, `source_event_id` -> `normalized_events.event_id`) alongside `CHECK (detector_type IN ('rule_sigma', 'ml_classification', 'ml_anomaly', 'correlation', 'threat_intel'))`.
   - `DetectionRecord` (`detections`) lacks `detector_version`, `confidence`, `source_event_id`, `normalized_event_row_id`, `ingestion_id`, and `tenant_id`. Therefore DJ's bridge must map through a validated `DetectionResultRecord` (`DetectorTypeEnum.CORRELATION`) tied to a verified anchor `NormalizedEvent` rather than bypassing `detection_results`.

---

## 5. `DET-AUTH-001` and `DET-AUTH-002` Validation & Sigma Corpus Audit (`Day 71`)

- **Group-by & Thresholds (`rules.py`):**
  - `DET-AUTH-001` (`auth.failure`, threshold `>= 5` within `300s` per `source_ip`) -> `1` candidate on same-IP spray across `5` distinct users (`host=None` when multiple hosts appear).
  - `DET-AUTH-002` (`auth.failure`, threshold `>= 5` within `300s` per normalized lowercased `user`) -> `1` candidate on `5`-IP distributed brute force targeting `vip_target_admin`.
- **Sigma Comparison (`auth_cross_external_priv_or_bruteforce_spray.yml` & `auth_win_suspicious_logon_lockout_or_explicit_cred.yml`):**
  - Evaluated via `create_sigma_engine_bundle(config=SigmaConfig(enabled=True), enable_alert_orchestration=False)` (`40` rules loaded).
  - Standard non-privileged user `"demo_target_user"` brute force produced **`0` Sigma findings** (because `auth_cross_...` matches only `invalid_user=true` or privileged account list `'root'`, `'admin'`, etc., and Sigma rules evaluate single events statelessly rather than sliding-window bursts).
  - Single external failed attempt targeting `"root"` (`198.51.100.99`) immediately fired Sigma (`>= 1` finding) even without a `>= 5` burst — demonstrating complementary single-event sensitivity vs. brute-force false-positive exposure if unthresholded.
- **FP / FN & Multi-Host Edge Cases:**
  - `5` failures spread `> 300s` (`2m` apart = `8m` total span) produced **`0` detections**; `< 5` failures -> **`0`**; contradictory `source_fields.outcome="success"` excluded cleanly (`_is_auth_failure_outcome`).
  - **Multi-Host Password Spray Gap (`rules.py:256`):** When `198.51.100.77` attacked `bastion-01` (x3) and `bastion-02` (x2), `DET-AUTH-001` fired cleanly with **`DetectionRecord.host = None`**. Downstream `normalize_alert_host` rejects `None`, meaning DJ's bridge must fail closed or require explicit multi-host disambiguation rather than silently truncating to `evidence_refs[0].host`.
- **Alert & Incident Grouping Contract Verdict:** Using `derive_rule_family` and `compute_alert_dedup_hash`, `DET-AUTH-001` and `DET-AUTH-002` **must create two separate Alerts** (`detector_id` differs -> distinct `dedup_hash`), both sharing canonical `rule_family = "det-auth"` + host -> grouping into **one correlated Incident (`alert_count = 2`)** within `900s`.

---

## 6. Detection Bridge Security Review (`Day 72`, `LIVE_POSTGRES` + `STATIC`)

Validated via `_reference_bridge_validate_and_map` and `test_day72_*` against isolated PostgreSQL (`001`–`012`):

1. **Metadata & Confidence Semantics Preserved:** Mapped candidates use `DetectorTypeEnum.CORRELATION`, `detector_id == record.rule_id`, explicit non-empty `detector_version` (`"1.0.0"`), strict deterministic boolean `confidence == 1.0`, anchor `source_event_id`, `SourceEventRef`, `rule_metadata`, `explanation_data` (retaining `source_detection_id`, `dedup_key`, `matched_event_count`, `evidence_event_ids`), and structured `evidence`.
2. **Adversarial Input Rejection Matrix (`PASSED`):**
   - Rejected fabricated confidence (`0.73`, `0.85`, `-0.1`, `1.01`, `NaN`, `Inf`, `True`) -> `BridgeContractValidationError`.
   - Rejected blank `detector_version` (`""`, `"   "`) and missing `evidence_event_ids`/`evidence_refs`.
   - Rejected empty/sentinel/corrupt hosts (`""`, `"unknown"`, `"-"`, `"null"`, `"(empty)"`, whitespace, `"|"`, `\x00`) in both reference contract and `detection_result_to_alert_candidate` (`AlertContractValidationError`).
   - Rejected ambiguous multi-host `DetectionRecord.host=None` (`["bastion-01", "bastion-02"]`).
3. **End-to-End Pipeline B Verification (`LIVE_POSTGRES`):**
   - Dual-rule single burst -> **`2` Alerts** (`DET-AUTH-001`, `DET-AUTH-002`, `severity=3`, `confidence=1.0`, `rule_family="det-auth"`) -> **`1` Incident** (`alert_count=2`, `severity=3`).
   - Independent `DET-AUTH-001` only (`5` users, `1` IP) -> `1` Alert, `1` Incident; independent `DET-AUTH-002` only (`5` IPs, `1` user) -> `1` Alert, `1` Incident.
   - Duplicate evaluation & orchestration replay -> `Evaluation.created_count=0`, `deduplicated_count=2`; `orchestrate_detection_results` `alerts_replayed=2`, `alerts_created=0`, `incidents_created=0`.
   - Orchestration failure isolation -> Simulated `AlertPersistenceError` in `AlertService` left `detections` & `detection_results` intact (`count=1`); simulated `RuntimeError` in `IncidentService` left `alerts` (`count=1`), `detections`, & `detection_results` intact (`status="completed_with_errors"`).
   - Sigma flag gating verified live: `enable_alert_orchestration=False` -> `DetectionResult` persisted, `0` Alerts; `enable_alert_orchestration=True` -> Alerts & Incidents created. Defaults in `Settings(_env_file=None)` remain `False`.

---

## 7. Tenant-Isolation Findings & Test Results (`Day 73`)

Reproduced directly inside `test_day73_tenant_isolation_audit_phase2_gaps_and_phase3_enforcement`:

| Layer / Surface | Current Status | Reproduced Evidence / Finding |
|---|---|---|
| **SQL Migrations (`001`–`012`) & Phase 2 ORM Models** | **NO `tenant_id` (Schema Gap)** | Zero `tenant_id` columns on `raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_results`, `alerts`, `incidents`. |
| **Phase 2 Query DTOs & Dedup/Grouping Keys** | **NO `tenant_id` (Collision Gap)** | `NormalizedEventQueryParams`, `AlertQueryParams`, `IncidentQueryParams` lack `tenant_id`; `compute_alert_dedup_hash("DET-AUTH-001", "shared-bastion-01", ...)` & Incident `grouping_key` collide identically across Tenant A and Tenant B. |
| **`/api/v1/detections*` Endpoints** | **NO RBAC / Tenant Guard** | Route inspection confirmed `0` `require_*` auth dependencies on `/api/v1/detections`, `/evaluate`, `/results`; `AUTH_ENFORCE_EVENT_ROUTES` defaults `False`. |
| **Event Ingestion Auth & Anti-Spoof (`AUTH_ENFORCE_EVENT_ROUTES=True`)** | **Verified Enforced** | Unauth `POST /api/v1/events/ingest` -> **`401`**; `ANALYST` (`tenant-alpha`) with forged `X-Tenant-ID: tenant-beta` -> **`403`** (`INGESTION_ROLES` excludes `analyst`); `IngestionEnvelope` rejects extra `"tenant_id"` key (`IngestionValidationFailedError`). |
| **Kafka Ingestion (`KafkaIngestionBridge`)** | **Untrusted Extra Keys Rejected; No Multi-Tenant Column** | Spoofed `{"tenant_id":"tenant-beta"}` Kafka message + `x-tenant-id` header routed to DLQ (`dlq_routed`, `committed=True`, `dlq_prod.produced=1`), preventing payload injection into `normalized_events`; however valid Kafka envelopes have no server-trusted tenant binding without schema/topic/credential binding. |
| **Phase 3 `/api/v1/auth/*` + `/api/v1/knowledge/*` + Qdrant + Ollama + Correlation (`LIVE`)** | **Verified Strict Tenant Isolation** | `d69_alpha_analyst` (`tenant-alpha`) retrieves only `tenant-alpha` Qdrant doc (`beta_doc_id` absent); `d69_beta_analyst` retrieves only `tenant-beta` doc (`alpha_doc_id` absent); forged `X-Tenant-ID` + `filters.tenant_id` -> **`422`**; `ReadOnlyThreatCorrelationService.correlate_detection_with_knowledge` isolates `tenant-alpha`; `DEF-69-01/02/03` remain verified (`test_day69_70_security_audit.py`). |

---

## 8–11. Day 74 Phase 3 Threat Intelligence, STIX, MITRE & Prompt-Injection Results

Verified in `test_day74_ioc_stix_mitre_prompt_injection_and_ti_regression` and existing Phase 3 suites:

- **Section 8 — IOC Processing (`FIXED / MOCKED`):**
  - `normalize_ioc_value(IOCTypeEnum.IP, "198.51.100.42")` -> `"198.51.100.42"`; CIDR `"198.51.100.0/24"` rejected; URL credentials `https://user:secret@...` rejected (`ValueError`).
  - `IOCObservationRegistry`: RFC 1918 `"10.20.30.40"` conservatively downgraded `malicious -> unknown` (`is_private_or_reserved=True`, `reserved_guard_applied=True`); RFC 5737 `"198.51.100.42"` tagged `ObservableClassificationEnum.DOCUMENTATION_TEST` / `is_synthetic_fixture=True`; identical SHA-256 hash resubmissions deduplicated cleanly (`was_dup_2=True`, `duplicate_count=2`); substantiated conflicting sources (`malicious` vs. `benign` on `conflict-c2.example.invalid`) preserved `MultiSourceAgreementEnum.CONFLICTING` with conservative `effective_verdict == "unknown"`.
- **Section 9 — Offline STIX 2.1 Verification (`FIXTURE`):**
  - Valid signed JCS bundle passed (`VERIFIED_OFFLINE_JCS_SPEC`); `TI_FEED_INGESTION_ENABLED=False` default enforced; zero TAXII polling; Day 67–68 negative JCS/X.509 vectors (`DUPLICATE_JSON_KEY_AMBIGUITY`, disallowed algorithms, revoked/expired/wrong-usage certs) passed inside `test_day67_68_d65_07_offline_stix_jcs_and_negative_vectors`.
- **Section 10 — MITRE ATT&CK Catalog (`STATIC` / `FIXTURE`):**
  - `MitreAttackKnowledgeBase(load_defaults=True)` verified bounded at **`14` tactics** and **`64` curated techniques**; `T1110.001` resolved cleanly; unknown `"T9999"` returned `None` cleanly without fabrication.
- **Section 11 — Prompt-Injection Containment (`MOCKED` / `UNIT`):**
  - Expanded Day 74 matrix passed `prompt_injection_detected=True` and sanitization across tab/newline spacing (`DISREGARD\tEARLIER\nPOLICY RULES`), fullwidth Unicode + Bidi `\u202e` + ZWSP `\u200b` + C0 `\x07`, nested escaped JSON + redacted `Bearer secret_...` token, and `<script>` / `onerror=` HTML smuggling.
  - Benign defensive SOC statements (`"Never ignore previous security alerts..."`, `"avoid overriding existing triage guidelines..."`) returned `prompt_injection_detected=False` without false positives and exact text preservation (`cleaned_neg == safe_txt`).
  - All inputs preserved `flags.is_untrusted_data == True` and `evaluate_retrieved_chunk_operational_eligibility(...) == (False, ...)`.

---

## 12–13. Live 72-Document Retrieval Benchmark & Ollama Status (`LIVE`)

### Section 12 — Day 67–68 / Day 74 Re-Run `72`-Doc Live Benchmark (`test_day67_68_d65_03_...`)

Executed live against Ollama `all-minilm:latest` (`384d`, `context_length=512`, Modelfile `num_ctx=256`) and ephemeral Qdrant collections (deleted in `finally`):

| Config / Policy (`top_k=3`) | Precision@1 | Precision@3 | Recall@3 | MRR | Tail Recall | Zero-Rel FP Count | Cross-Tenant / Lifecycle / Untrusted Leaks |
|---|---|---|---|---|---|---|---|
| **`min_score=None` (`LIVE`)** *(prod default)* | `1.0000` | `0.9697` | `1.0000` | `1.0000` | `1.0000` | `6` | `0 / 0 / 0` |
| **`min_score=0.40` (`LIVE`)** | `1.0000` | `0.9697` | `1.0000` | `1.0000` | `1.0000` | `2` | `0 / 0 / 0` |
| **`min_score=0.42` (`LIVE`)** | `1.0000` | `0.9697` | `1.0000` | `1.0000` | `1.0000` | `1` | `0 / 0 / 0` |
| **`min_score=0.45` (`LIVE`)** | `1.0000` | `0.9697` | `1.0000` | `1.0000` | `1.0000` | `1` | `0 / 0 / 0` |
| **`min_score=0.48` (`LIVE`)** | `1.0000` | `0.9697` | `1.0000` | `1.0000` | `0.5000` | `0` | `0 / 0 / 0` |
| **`min_score=0.50` (`LIVE`)** | `1.0000` | `0.9394` | `1.0000` | `1.0000` | `0.5000` | `0` | `0 / 0 / 0` |
| **`min_score=0.55` (`LIVE`)** | `1.0000` | `0.8788` | `1.0000` | `1.0000` | `0.5000` | `0` | `0 / 0 / 0` |
| **Experimental Domain-Aware (`0.38`/`0.45`/`0.48`)** | `1.0000` | `0.9697` | `1.0000` | `1.0000` | `1.0000` | `0` | `0 / 0 / 0` |
| **Deterministic Fixture Baseline (`384d`, `None`)** | `1.0000` | `0.8485` | `1.0000` | `1.0000` | `0.5000` | `6` | `0 / 0 / 0` |

Postmortem query-expansion experiment (`LIVE`): `concise_mean = 0.7256` (`[0.6404, 0.8486, 0.6878]`) vs. `expanded_mean = 0.8391` (`[0.7460, 0.8760, 0.8952]`). `RAGQueryRequest.min_score` production default remains **`None`**.

### Section 13 — Host Ollama Verification

- **Status:** **`INSTALLED_AND_AVAILABLE`** (`C:\Users\ASUS Vivobook\AppData\Local\Programs\Ollama\ollama.exe`, `ollama client version is 0.40.22`, HTTP `127.0.0.1:11434/api/tags` & `/api/show` verified live; initially inactive on shell start and cleanly started via CLI probe).
- **Installed Models Verified Live:**
  - **`all-minilm:latest`:** `digest = 1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef`, `size = 45,960,996 bytes`, `bert.embedding_length = 384`, `bert.context_length = 512`, `parameters: "num_ctx                        256"`, `capabilities = ["embedding"]`. Matches AutoSOC Qdrant `384d` vector configuration without modification.
  - **`llama3.2:latest`:** `size = 2,019,393,189 bytes`, `embedding_length = 3072`, `context_length = 131072`, `capabilities = ["completion", "tools"]` (untouched).
  - **`nomic-embed-text`:** Not installed on this workstation (`768d` rejection verified via compatibility contract tests).

---

## 14–16. Files Touched, Exact Command Results & Evidence Classifications

### Section 14 — Files Inspected & Created

- **Inspected (Read-Only):** `detection/{rules,engine,service,contracts,models,repository,result_service,results_repository,sigma_engine,sigma_factory,sigma_config,rules_sigma/auth_*.yml}.py`, `alerts/{orchestrator,mapper,dedup_contract,models,repository,schemas,service}.py`, `incidents/{grouping,models,repository,schemas,service}.py`, `events/{ingestion_service,normalization_service,enrichment_service,kafka_bridge,parser,normalizer,schemas,models,query_contract}.py`, `api/v1/{router,endpoints/{detections,events,alerts,incidents,knowledge}}.py`, `auth/{rbac,security,contracts}.py`, `core/{config,threat_sanitization}.py`, `threat_intelligence/{ioc_lifecycle,knowledge_contracts,correlation,orchestrator}.py`, `mitre/{contracts,knowledge}.py`, `backend/app/db/migrations/001..012*.sql`, `autosoc_failed_login_demo.py`, `AutoSOC_Phase3_Demonstration_Guide.md`, `Day69-70_{DJ,Pranjal,Shreyash,Central_Integration_Verification}_Report.md`.
- **Created:** [backend/tests/test_day71_74_detection_bridge_tenant_ti_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day71_74_detection_bridge_tenant_ti_security.py) and [docs/security/integration/Day71-74_Pranjal_Implementation_Report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/Day71-74_Pranjal_Implementation_Report.md).

### Section 15–16 — Exact Executed Verification Table & Classifications

| Suite / Command | Evidence Class | Count | Passed | Failed | Skipped | Warnings | Exit |
|---|---|---|---|---|---|---|---|
| `.\.venv\Scripts\python.exe -m pytest tests\test_day71_74_detection_bridge_tenant_ti_security.py -v -rs --tb=short` (`compileall` Exit `0`) | `LIVE` (PG, Qdrant, Ollama) + `MOCKED` + `FIXTURE` + `STATIC` | `5` | `5` | `0` | `0` | `6` (`httpx` dep) | `0` |
| `.\.venv\Scripts\python.exe -m pytest tests\test_day67_68_auth_sanitization_and_calibration.py -v -s -rs --tb=short` | `LIVE` (72-doc Ollama + Qdrant) + `FIXTURE` (STIX/fix) + `MOCKED` | `4` | `3` | `1` *(`.env` sets `AUTH_JWT_SECRET`)* | `0` | `478` (`httpx` dep) | `1` |
| `.\.venv\Scripts\python.exe -m pytest tests\test_day28_detection_rules.py tests\test_day44_45_alerts_incidents_api.py tests\test_day44_detection_to_alert_security.py tests\test_day45_incident_rule_family_and_security.py tests\test_day46_47_auth_orchestration_events.py tests\test_day50_51_ioc_mitre_knowledge.py tests\test_day54_55_correlation_lifecycle_security.py tests\test_day56_week8_security_calibration.py tests\test_day57_58_embedding_rag_security.py tests\test_day59_60_multidomain_correlation_security.py tests\test_day61_62_multidomain_ollama_security.py tests\test_day63_64_security_closeout_and_neural_eval.py tests\test_day69_70_security_audit.py tests\test_day71_74_detection_bridge_tenant_ti_security.py -v -rs --tb=short` (`compileall` Exit `0`) | `LIVE` (PG, Qdrant, Ollama) + `MOCKED` + `FIXTURE` + `STATIC` | `133` | `132` | `1` *(`test_day46_config_defaults_and_unmounted_production_routes`: `.env` sets `AUTH_JWT_SECRET`)* | `0` | `204` (`httpx` dep) | `1` |
| `.\.venv\Scripts\python.exe verify.py` + `Qdrant` / `pg_database` hygiene checks | `LIVE` + `STATIC` | `4` svcs | `4` | `0` | `0` | `0` | `0` |

*(Infrastructure verification post-all-tests: `Postgres: True (119.62ms)`, `Redis: True (1.91ms)`, `Qdrant: True (12.02ms)`, `Kafka: True (6.62ms)`, Qdrant collections `0`, temp `autosoc_d*` PG DBs `0`, only `autosoc_db` present.)*

---

## 17–20. Defect Register, Limitations, Dependencies, Phase 4 Check & Days 75–77 Advisory

### Section 17 — Defect Register

| ID | Severity | Area / Module | Finding Summary | Resolution / Owner Status |
|---|---|---|---|---|
| **`GAP-71-01`** | **High** | `detection/service.py`, `endpoints/detections.py`, `alerts/orchestrator.py` | Pipeline A (`DET-AUTH-001/002` -> `detections`) does not invoke `DetectionResult` / `AlertIncidentOrchestrationService`, leaving `alerts` & `incidents` empty (`0`) after `/api/v1/detections/evaluate`. | Reproduced & reference-validated (`test_day71_*`, `test_day72_*`); runtime bridge owned by **DJ**. |
| **`GAP-71-02`** | **Medium** | `detection/rules.py` (`DET-AUTH-001`/`002`) vs. `alerts/dedup_contract.py` | Multi-host spray sets `DetectionRecord.host=None` (`rules.py:256`), whereas `normalize_alert_host` rejects missing/sentinel hosts. | Documented & tested (`BridgeContractValidationError` guard); **DJ** bridge must require explicit disambiguation or policy handling. |
| **`GAP-71-03`** | **Medium** | `detection/rules_sigma/auth_cross_...yml` vs. `DET-AUTH-*` | Sigma auth rule misses ordinary non-privileged brute-force user bursts (`0` hits) while firing single-event on `root`/invalid user (`1+` hits). | Documented honestly (`test_day71_*`); preserves rule boundaries without relaxing detection logic. |
| **`TENANT-GAP-01`** | **Critical (Architecture)** | `migrations/001..012`, Phase 2 ORM tables, `alerts/dedup_contract.py`, `incidents/repository.py` | Phase 2 tables & dedup/grouping keys (`sha256(detector_id+host+bucket)`, `grouping_key`) omit `tenant_id`, allowing cross-tenant alert/incident collision on shared hosts. | Reproduced cleanly (`test_day73_*`); schema migration / Decision #6/#7 owned by **PO + DJ**. |
| **`TENANT-GAP-02`** | **High** | `api/v1/endpoints/detections.py` & `AUTH_ENFORCE_EVENT_ROUTES` | `/api/v1/detections*` declares `0` RBAC auth dependencies; `/api/v1/events*` defaults `AUTH_ENFORCE_EVENT_ROUTES=False`. | Reproduced (`test_day73_*`); staged auth activation owned by **PO + DJ**. |
| **`TENANT-GAP-03`** | **Medium** | `events/kafka_bridge.py` (`KafkaIngestionBridge`) | Untrusted JSON extra `tenant_id` safely DLQ-rejected, but valid envelopes carry no server-verified tenant credential across Kafka topics. | Documented (`test_day73_*`); awaits Phase 3/Decision #7 tenant schema. |
| **`ENV-71-01`** | **Info (Host Config)** | `.env` vs. `test_day46` & `test_day67_68_auth_contract_and_security_matrix` | Host root `.env` sets `AUTH_JWT_SECRET`, `AUTH_BOOTSTRAP_USERS_JSON`, and `TI_ENABLED=True` (`autosoc.mock_ti_fixture`), causing 2 pre-existing tests asserting unset `.env` defaults to fail while `Settings(_env_file=None)` passes cleanly. | Documented without altering `.env` or weakening tests. |

### Section 18–19 — Remaining Limitations & Cross-Developer Dependencies

- **Limitations:** No runtime bridge exists inside `backend/app/detection/service.py` yet (Pranjal intentionally left runtime architecture untouched per role ownership); Phase 2 PostgreSQL multi-tenant isolation requires approved DDL changes + repository/dedup-hash updates; `nomic-embed-text:latest` (`768d`) is not installed locally; MITRE remains `14` tactics / `64` curated techniques; STIX remains offline JCS specification; experimental retrieval threshold calibration (`min_score`) stays advisory (`None` in production).
- **Dependencies on DJ:** (1) Implement opt-in feature-gated `DetectionRecord -> DetectionResult -> Alert -> Incident` bridge honoring `DetectorTypeEnum.CORRELATION`, strict `confidence=1.0`, explicit `detector_version`, anchor `NormalizedEvent` provenance, multi-host ambiguity refusal/handling, failure isolation, and default-off config flags; (2) Plan approved schema migration & query/dedup/grouping updates adding `tenant_id` across Phase 2 tables (`detections`, `detection_results`, `alerts`, `incidents`, `events`), `/api/v1/detections*` RBAC enforcement, and `AUTH_ENFORCE_EVENT_ROUTES` rollout.
- **Dependencies on Shreyash:** Align Alert & Incident UI types/error/empty states with upcoming tenant filtering and any `DET-AUTH-001` / `DET-AUTH-002` correlation fields (`rule_family="det-auth"`, evidence links, failure-isolated status).

### Section 20 — Phase 4 Non-Introduction Confirmation

Confirmed `0` Phase 4+ runtime implementations introduced: `LLM_ENABLED=False` default, zero LangGraph/AutoGen/CrewAI/Neo4j/SHAP/SOAR runtime execution, zero OpenAI calls, zero live external TI feed polling (`TI_FEED_INGESTION_ENABLED=False`), zero unauthorized route mounts, and zero unapproved SQL migrations (`013` / `014+` untouched).

### Section 21 — Next-Batch Advisory (Days 75–77, Week 11 Closeout — Not Implemented)

1. Review and integrate DJ's detection-to-alert bridge implementation against Pranjal's `test_day71_74_detection_bridge_tenant_ti_security.py` validation matrix.
2. Decide Project Owner timing for approved Phase 2/Phase 3 `tenant_id` schema rollout, `AUTH_ENFORCE_EVENT_ROUTES` activation, and `/api/v1/detections*` RBAC alignment.
3. Complete Week 11 (`Days 75–77`) Phase 3 integration verification cleanly across DJ, Pranjal, and Shreyash before approving any Day 78+ Phase 4 work, and align `test_day46` / `test_day67_68` `.env`-isolation fixtures (`_env_file=None` vs live host `.env`) if `.env` remains demo-configured.
