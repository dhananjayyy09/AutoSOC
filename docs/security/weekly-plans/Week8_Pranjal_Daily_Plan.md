# AutoSOC — Week 8 Daily Implementation Plan (Pranjal: Threat Intelligence, IOC Processing, MITRE ATT&CK & Security QA)

**Status:** `DAYS_50_51_COMPLETED | DAYS_52_56_PLANNED` *(Phase 2 Accepted Baseline: `develop` `fe20e93` merging `integration/day48-49` `71c17c6`)*
**Owner:** Pranjal (Cybersecurity Pipeline, Threat Intelligence, IOC Processing, MITRE Mapping & Security Evaluation)
**Roadmap Position:** Phase 3 — Threat Intelligence and Knowledge Layer *(Weeks 8–11, Days 50–77)* | Week 8 *(Days 50–56)*
**Active Branch:** `feature/pranjal/day50-51` *(branched from accepted baseline `develop` @ `fe20e93`; Phase 2 formally completed & accepted)*
**Previous Phase Reference:** [day48-49_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day48-49_pranjal_implementation_report.md)

> **Scope & Roadmap Discipline:** Week 8 spans **Days 50–56** inside **Phase 3 (Threat Intelligence and Knowledge Layer)**. Days 50–51 are implemented and verified offline; Days 52–56 below define the planned Week 8 progression subject to maintainer review and central integration gates, with **zero** Phase 4+ capabilities (ML scoring activation, SHAP, autonomous containment/SOAR, Neo4j graph orchestration, or live unconfigured TI feeds) introduced prematurely.

---

## 1. Week 8 Phase 3 Objectives (Days 50–56)

Following formal maintainer acceptance of Phase 2 (`Days 22–49`, ending at `fe20e93`), Week 8 establishes the **Threat Intelligence and Knowledge Layer** atop AutoSOC's existing Phase 2 normalization (`backend/app/events/`), detection (`backend/app/detection/`, 40-rule Sigma catalog), alert/incident pipeline (`backend/app/alerts/`, `backend/app/incidents/`), and Day 9–11 deterministic observable enrichment & TI provider reliability foundations (`backend/app/threat_intelligence/`):

1. **Approved Threat-Intelligence Source Inventory:** Document source identity, category, provenance, ingestion method, trust/confidence bounds, license/usage constraints, format, supported IOC types, validation rules, and fail-closed behavior across MITRE ATT&CK, structured IOC feeds, observable lookup adapters, and curated threat reports/playbooks without assuming external API keys or network downloads.
2. **Canonical IOC Normalization, Lifecycle & Deduplication:** Standardize IPv4/IPv6 (with RFC 1918/reserved non-malicious default guard), Domain, URL (path/query case preserved; dangerous schemes/credentials blocked), and File Hash (`md5`, `sha1`, `sha256` integrity-preserving canonicalization), with strict provenance, UTC timestamps, finite confidence bounds `[0.0, 1.0]`, expiration tracking, conservative multi-source deduplication, and untrusted text neutralization.
3. **Provider-Neutral TI Feed & Playbook Ingestion:** Implement bounded offline-testable feed/batch and curated advisory ingestion with byte limits, pagination/batching, retryable vs terminal error classification, timeout enforcement, duplicate batch/IOC protection, per-record error isolation, and secret-scrubbed logging.
4. **MITRE ATT&CK Knowledge Validation & Ingestion:** Establish canonical `Txxxx` / `Txxxx.xxx` and `TAxxxx` contracts, STIX 2.1 Enterprise bundle + structured JSON ingestion, curated offline baseline aligned with AutoSOC's Sigma rules (`14` Enterprise tactics + loaded Sigma rule techniques + parent techniques), and unknown/hallucinated technique ID rejection/quarantine (`REQ-OUTPUT-004`).
5. **RAG Knowledge Security & Deterministic Evaluation (Coordinated with DJ & Shreyash):** Enforce chunk provenance, `is_untrusted_data=True` markers, expired/revoked filtering, prompt-injection neutralization, and zero raw telemetry leakage across Day 52+ Qdrant chunk indexing (`QdrantPayloadFilterContract`) and TI/ATT&CK UI views (`IOCListItemDTO`, `IOCDetailDTO`, `MitreTechniqueDisplayDTO`, `ThreatIntelSourceStatusDTO`).

---

## 2. Daily Schedule (Days 50–56)

### Day 50 — Threat-Intelligence Source, IOC & MITRE ATT&CK Contract Foundation (`COMPLETED`)
*(Daily Record: [Day50_Pranjal_Implementation.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/daily-plans/week8/Day50_Pranjal_Implementation.md))*
- **Objective:** Audit accepted Phase 1–2 contracts and freeze canonical Pydantic models for approved TI sources, IOC records, MITRE ATT&CK objects, and DJ/Shreyash coordination DTOs.
- **Tasks Completed:**
  1. Audited `docs/research/research-plan.md`, `docs/research/dataset-plan.md`, `docs/database/initial-data-model.md`, `docs/security/security-baseline.md`, `docs/security/detection-pipeline.md`, `backend/app/threat_intelligence/`, `backend/app/detection/sigma_pipeline.py`, and AutoSOC's loaded Sigma rule corpus.
  2. Defined `APPROVED_TI_SOURCE_INVENTORY` and `ThreatIntelSourceMetadata` models in [knowledge_contracts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/threat_intelligence/knowledge_contracts.py).
  3. Defined canonical IOC normalization & schema contracts (`CanonicalIOCRecord`, `IOCInputRecord`, `IOCSourceProvenance`, `normalize_ioc_value`) plus shared DJ/Shreyash coordination contracts (`ThreatIntelKnowledgeChunkContract`, `QdrantPayloadFilterContract`, `IOCListItemDTO`, `IOCDetailDTO`, `IOCListResponse`, `ThreatIntelSourceStatusDTO`).
  4. Defined canonical MITRE ATT&CK contracts in [contracts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/mitre/contracts.py) (`MitreTacticRecord`, `MitreTechniqueRecord`, `MitreTechniqueDisplayDTO`, `MitreKnowledgeChunkContract`, `normalize_mitre_technique_id`, `normalize_mitre_tactic_id`).

### Day 51 — IOC Processing, Feed Adapter, MITRE Ingestion & Security Evaluation (`COMPLETED`)
*(Daily Record: [Day51_Pranjal_Implementation.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/daily-plans/week8/Day51_Pranjal_Implementation.md))*
- **Objective:** Deliver bounded offline TI feed ingestion, STIX 2.1 MITRE parsing & anti-hallucination validation, deterministic synthetic evaluation fixtures, and adversarial sanitization tests.
- **Tasks Completed:**
  1. Extracted acyclic untrusted threat text sanitization & UTC validation helpers into [threat_sanitization.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/threat_sanitization.py) (re-exported via [_security_utils.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/threat_intelligence/_security_utils.py)).
  2. Implemented `JsonIOCFeedAdapter` and `ThreatIntelKnowledgeIngestionService` in [feed_adapter.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/threat_intelligence/feed_adapter.py) (`1 MiB` byte cap, `1,000`-record slice limit, timeout/retryable/terminal taxonomy, duplicate batch SHA-256 guard, MISP Event/Attribute support, conservative multi-source merge, untrusted HTML/prompt-injection neutralization, redacted logging).
  3. Implemented offline deterministic MITRE knowledge ingestion & bounded STIX 2.1 Enterprise bundle parser in [knowledge.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/mitre/knowledge.py) (`MitreAttackKnowledgeBase`, `ingest_stix_bundle`, `validate_technique_ids`) covering all `14` Enterprise tactics and parent + sub-technique validation against AutoSOC's Sigma rule ATT&CK IDs.
  4. Created deterministic synthetic fixture & adversarial test suite [test_day50_51_ioc_mitre_knowledge.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day50_51_ioc_mitre_knowledge.py) and ran full focused + Phase 2 regression verification.

### Day 52 — Threat-Report & Curated SOC Playbook Knowledge Contracts (`PLANNED — PENDING MAINTAINER APPROVAL`)
- **Objective:** Extend Pranjal's Day 50–51 source inventory by formalizing validation, chunking, and sanitization contracts for the `verified_threat_reports_playbooks` source category (`STRUCTURED_MARKDOWN_JSON`).
- **Planned Tasks:**
  1. Define typed schema contracts for curated incident-response playbooks and vetted DFIR threat advisories (authoritative source provenance, versioning, referenced ATT&CK IDs validated via `MitreAttackKnowledgeBase`, and referenced IOCs validated via `canonicalize_ioc_record`).
  2. Enforce bounded section chunking with `content_sha256`, `is_untrusted_data=True`, HTML/script/credential stripping, and prompt-injection tagging prior to any vector storage.
  3. Build deterministic offline fixture playbooks (e.g., LSASS Credential Dump `T1003.001`, PowerShell Staging `T1059.001`, DNS Tunneling/DGA `T1071.004`/`T1568.002`) with unit tests verifying invalid/hallucinated ATT&CK IDs inside playbooks fail validation cleanly (`REQ-OUTPUT-004`).
- **Dependencies:** Accepted Day 50–51 TI/MITRE foundation.
- **Explicit Exclusions:** Live web scraping, arbitrary external PDF uploads without sandboxed parser controls, LLM summarization/execution, SOAR playbook auto-execution.

### Day 53 — Qdrant RAG Chunk Provenance & Prompt-Injection Security Validation (`PLANNED — PENDING MAINTAINER APPROVAL`)
- **Objective:** Verify end-to-end security boundaries between Pranjal's validated TI/MITRE/playbook chunks and DJ's Day 52+ Qdrant RAG indexing/retrieval layer.
- **Planned Tasks:**
  1. Coordinate contract validation tests verifying DJ's Qdrant payload indexing preserves `ThreatIntelKnowledgeChunkContract`, `MitreKnowledgeChunkContract`, and `QdrantPayloadFilterContract` (`source_id`, `source_version`, `ingested_at`, `content_sha256`, `exclude_expired`, `is_untrusted_data`).
  2. Author adversarial RAG poisoning & injection security tests verifying:
     - Embedded prompt-injection instructions inside IOC comments, MISP attributes, or ATT&CK descriptions remain flagged as untrusted passive data across chunking & retrieval.
     - Forbidden raw telemetry keys (`raw_payload`, `raw_event`) and secrets (`Bearer`, API keys) cannot pass into vector payloads or retrieval diagnostics.
     - Expired IOCs (`is_expired=True`) and revoked ATT&CK techniques (`revoked=True`) are excluded by default filter policies.
  3. Run isolated local integration check against `QdrantService` once DJ lands Qdrant collection initialization.
- **Dependencies:** DJ's Day 52–53 Qdrant indexing & storage PR/branch.
- **Explicit Exclusions:** Building a competing `QdrantService`, autonomous LLM agent reasoning, or unapproved external embedding API calls.

### Day 54 — Read-Only Detection / Alert TI & ATT&CK Context Correlation Validation (`PLANNED — PENDING MAINTAINER APPROVAL`)
- **Objective:** Validate offline deterministic read-only matching between AutoSOC detections/alerts (`DetectionResult` / `Alert`) and Pranjal's ingested TI/MITRE knowledge base without altering Phase 2 detection or dedup behavior.
- **Planned Tasks:**
  1. Implement/validate a pure read-only offline lookup bridge resolving observable indicators extracted from `DetectionResult.matched_indicators` / `Alert` context (`ip`, `domain`, `url`, `file_hash`) against `ThreatIntelKnowledgeIngestionService` and `MitreAttackKnowledgeBase`.
  2. Verify strict safety invariants:
     - Private/internal host IPs (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`, loopback, link-local) never elevate benign internal telemetry to malicious TI matches by default.
     - Unknown/hallucinated ATT&CK tags cannot enter correlated context summaries (`REQ-OUTPUT-004`).
     - Phase 2 Alert `dedup_hash`, Incident grouping (`15m + host + rule_family`), and default flags (`TI_ENABLED=False`, `SIGMA_DETECTION_ENABLED=False`) remain completely invariant.
  3. Add end-to-end multi-source replay tests (`Sysmon`, `Zeek`, `Suricata`, `Windows EventLog`, `Linux auth`) exercising canonical detection + offline TI/ATT&CK context attachment.
- **Dependencies:** Day 51 service contracts and DJ's persisted alert/TI query boundaries.
- **Explicit Exclusions:** Automated severity escalation policies, ML anomaly scoring, SHAP attribution, live VirusTotal/AbuseIPDB/MISP polling by default.

### Day 55 — Expiration Lifecycle, Multi-Source Conflict & Adversarial Feed Stress Verification (`PLANNED — PENDING MAINTAINER APPROVAL`)
- **Objective:** Stress-test operational resilience, IOC expiration/freshness transitions, high-volume paginated feed batching, and adversarial malformed/conflicting telemetry streams.
- **Planned Tasks:**
  1. Expand lifecycle evaluation tests covering IOC expiration (`expires_at <= now -> is_expired=True`), TTL re-activation when a newer authoritative feed extends `expires_at`, and multi-source provenance cap bounds (`<= 32` sources/tags).
  2. Test adversarial batch stress fixtures: multi-page feeds (`> 1,000` records paginated cleanly via `limit`/`offset`/`has_more`), mixed valid/malformed/oversized batches, Unicode Bidi/zero-width spoofing domains, IPv4-mapped IPv6 addresses, and contradictory multi-feed verdicts confirming 100% conservative `UNKNOWN` downgrade + audit warning retention.
  3. Verify `Shreyash` UI DTO alignment (`IOCListResponse`, `IOCDetailDTO`, `ThreatIntelSourceStatusDTO`, `MitreTechniqueDisplayDTO`) returns sanitized, deterministic, bounded results under degraded/partial-success states.
- **Dependencies:** Day 54 offline context validation; Shreyash `/threat-intelligence` & `/mitre` UI integration drafts.
- **Explicit Exclusions:** Live external threat-feed load testing against real third-party APIs.

### Day 56 — Week 8 Security Calibration Closeout & Week 9 Readiness Audit (`PLANNED — PENDING MAINTAINER APPROVAL`)
- **Objective:** Complete Week 8 security verification, finalize deterministic evaluation metrics across TI/IOC/MITRE/playbook knowledge ingestion, and prepare central Week 8 integration & Week 9 Phase 3 handoff evidence.
- **Planned Tasks:**
  1. Execute full Week 8 security regression matrix (Days 50–56 TI/IOC/MITRE/Playbook/RAG boundary suites + Day 9–15 enrichment/reliability tests + Phase 2 normalization/Sigma/alert/incident closure regressions).
  2. Audit zero secret leaks in logs, zero raw telemetry (`raw_payload`/`raw_event`) in TI/RAG stores, `100%` ATT&CK ID validation enforcement (`REQ-OUTPUT-004`), and confirm `Settings.TI_ENABLED=False` & `Settings.SIGMA_DETECTION_ENABLED=False` defaults remain intact.
  3. Reconcile cross-developer contracts with DJ and Shreyash for central integration review, update Week 8 completion report (`docs/security/integration/`), and document explicit readiness/limitations for Week 9 Phase 3 RAG/LLM evaluation work.
- **Dependencies:** Integrated Week 8 candidate across Pranjal, DJ, and Shreyash.
- **Acceptance Criteria:** All Week 8 & Phase 2 security suites green (`0` skipped/relaxed assertions), zero Phase 4+ leakage, and honest distinction between offline deterministic verification vs unconfigured external feeds.

---

## 3. Security Acceptance Criteria

1. **Zero Phase 2 Regression:** All existing `NormalizedEvent`, `DetectionResult`, `Alert`, `Incident`, `Sigma` (`40` rules, `SIGMA_DETECTION_ENABLED=False`), and Day 9–11 TI provider tests pass unchanged.
2. **Zero Scope Exclusions Violated:** No ML activation, SHAP, autonomous LLM triage execution, LangGraph agents, Neo4j orchestration, SOAR automated containment, or unapproved external downloads/keys.
3. **Strict Untrusted-Input & Provenance Controls:**
   - Malformed IPs, domains, URLs, file hashes, control/Unicode lookalikes, invalid UTC timestamps, out-of-range/boolean/non-finite confidence, and missing provenance rejected or quarantined cleanly.
   - Private/reserved IPs never treated as malicious by default.
   - HTML/script content and prompt-injection payloads treated strictly as inert sanitized data (`is_untrusted_data=True`), never executed or passed unguarded to any LLM.
   - Unknown/hallucinated MITRE ATT&CK technique IDs rejected/quarantined (`REQ-OUTPUT-004`).
   - Secrets (`Bearer ...`, `api_key=...`, credentials) scrubbed across errors, records, and logs.

---

## 4. Dependencies & Shared Coordination Boundaries

- **With DJ (Backend Architecture, DB & Qdrant Storage):**
  - Align `IOCListItemDTO` / `IOCDetailDTO`, `ThreatIntelSourceMetadata`, `MitreTechniqueDisplayDTO`, `ThreatIntelKnowledgeChunkContract` (`chunk_id`, `doc_type`, `source_id`, `source_version`, `ingested_at`, `content_sha256`, `mitre_tactics`, `mitre_techniques`, `is_untrusted_data`), `QdrantPayloadFilterContract`, and adapter/service ingestion boundaries. Do not create a competing `QdrantService` or SQL DDL migration independently.
- **With Shreyash (Frontend TI & MITRE Views):**
  - Align IOC list/detail DTOs (`items`, `count`, `total`, `limit`, `offset`, `has_more`), `ThreatIntelSourceStatusDTO`, `MitreTechniqueDisplayDTO`, sanitized validation error lists, and provenance display (`source_id`, `source_name`, `reference_url`, `first_seen`/`last_seen`, `verdict`, `confidence`).

---

## 5. Known Data-Source & Environmental Limitations

1. **No Live External TI Feeds Configured by Default:** `Settings.TI_ENABLED` is `False`, external API keys (`TI_VIRUSTOTAL_API_KEY`, `TI_ABUSEIPDB_API_KEY`, `TI_OTX_API_KEY`, `TI_GENERIC_API_KEY`) are unset/unconfigured by default, and MISP/TAXII/STIX live endpoints are unconfigured — Days 50–51 validate strictly against offline deterministic synthetic, MISP JSON, & STIX 2.1 fixtures (`fixture_only`), never claiming live external feed verification.
2. **RAG Embedding / Qdrant Vector Ingestion Pending Day 52–53:** Vector embeddings, Qdrant chunk indexing (`qdrant_service.check_health()` returned `False` from host script inspection while `autosoc_qdrant` container is up), and live RAG retrieval precision/recall await DJ's Day 52+ Qdrant storage integration.
3. **Retained Phase 2 Telemetry Limitations Intact:** Zeek `notice` Sigma parser exclusion, stateful Zeek `conn` fields, Linux `su`, Sysmon EventID 8 thread-address fields, DNS response-size metrics, and historical `<=40` rule pagination test assumption remain unchanged.
4. **Future Phase Controls Deferred:** No ML anomaly scoring activation, SHAP explainability, or automated response exists in Week 8.

---

## 6. Execution Log & Test Evidence *(Updated Through Day 51)*

- **Implemented Scope Verification Status:** `DAYS_50_51_COMPLETED` | `DAYS_52_56_PLANNED` (not yet implemented/executed)
- **Python Compilation:** `.\.venv\Scripts\python.exe -m compileall -q app tests` -> exit code `0`
- **Focused Day 50–51 Suite:** `.\.venv\Scripts\python.exe -m pytest tests/test_day50_51_ioc_mitre_knowledge.py -v -rs --tb=short` -> **`38 passed` (`0` failed, `0` skipped) in `12.07s`** *(hermetic offline synthetic/STIX 2.1/MISP JSON fixtures; zero live external network calls)*
- **TI & Enrichment Regression Suite:** `.\.venv\Scripts\python.exe -m pytest tests/test_day50_51_ioc_mitre_knowledge.py tests/test_enrichment.py tests/test_enrichment_foundation.py tests/test_threat_intelligence_day10.py tests/test_ti_provider_contract.py tests/test_ti_reliability_day11.py tests/test_day15_ti_reliability.py -q -rs --tb=short` -> **`112 passed` (`0` failed, `0` skipped) in `28.86s`**
- **Sigma, Normalization & Phase 2 Closure Regressions:** `.\.venv\Scripts\python.exe -m pytest tests/test_normalization.py tests/test_day34_parsers_normalization.py tests/test_day38_sigma_config_loader_factory.py tests/test_day39_detection_results_sigma_api.py tests/test_day42_week6_verification.py tests/test_day46_alert_pipeline_security_audit.py tests/test_day47_incident_auth_search_conservation_security.py tests/test_day48_49_phase2_security_closure.py -q -rs --tb=short` -> **`125 passed` (`0` failed, `0` skipped) in `231.14s`**
- **Workspace Cleanliness:** `git diff --check` -> exit code `0`
- **Day 50–51 Completion Report:** [day50-51_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day50-51_pranjal_implementation_report.md)

---

## 7. Immediate Next Step (Day 52–53 Advisory Only)

Proceed to **Day 52–53** above upon maintainer approval of Day 50–51: deliver `verified_threat_reports_playbooks` advisory/playbook sanitization & chunking validation contracts and coordinate Qdrant chunk provenance & prompt-injection boundary security verification with DJ and Shreyash.
