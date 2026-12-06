# Day 50 — Threat-Intelligence Source, Canonical IOC & MITRE ATT&CK Contract Foundation (Pranjal)

- **Branch / Baseline:** `feature/pranjal/day50-51` atop `develop` (`fe20e93`, accepted Phase 2 closeout)
- **Phase / Week:** Phase 3 — Threat Intelligence & Knowledge Layer | Week 8, Day 50
- **Status:** `COMPLETED` (verified against `test_day50_51_ioc_mitre_knowledge.py` & TI regressions)

## 1. Repository Audit Summary

Inspected existing Phase 1–2 code and Phase 3 planning documents prior to authoring new contracts:
- `docs/research/research-plan.md`, `docs/research/dataset-plan.md`, `docs/database/initial-data-model.md` (`IndicatorOfCompromise`, `MitreTechnique`), `docs/security/security-baseline.md` (`REQ-OUTPUT-004`, `REQ-INJECT-*`, `REQ-INPUT-*`), `docs/security/detection-pipeline.md`, `docs/security/security-tools.md` (`MISP`, `STIX 2.1`, `ATT&CK`).
- `backend/app/threat_intelligence/`: existing Day 9–11 observable enrichment modules (`schemas.py`, `enricher.py`, `providers.py`, `provider_contract.py`, `mock_adapter.py`, `cache.py`, `reliability.py`, `orchestrator.py`, `ti_adapter.py`) handling per-event `ObservableTypeEnum` (`ip`, `domain`, `url`, `file_hash`) extraction, RFC 1918/RFC 5737 factual classification (`DeterministicLocalEnrichmentProvider`), and observable lookup adapters (`VirusTotalProvider`, `AbuseIPDBProvider`, `GenericHTTPThreatIntelProvider`, `FixtureThreatIntelProvider`).
- `backend/app/detection/sigma_pipeline.py` & `backend/app/detection/rules_sigma/`: existing `40` curated Sigma rules referencing `9` unique ATT&CK tactics (`TA0001..TA0011`) and `45` unique ATT&CK techniques/sub-techniques (`T1003`..`T1573.002`), plus `MITRE_TACTIC_TAG_TO_ID` mapping `14` Enterprise tactics.
- Gaps identified for Day 50–51: `backend/app/mitre/__init__.py` and `backend/app/rag/__init__.py` were empty (`0` bytes), no canonical IOC knowledge-store/feed ingestion contract existed separate from per-event observable lookup, and no authoritative ATT&CK technique/STIX validation registry existed to reject unknown/hallucinated IDs (`REQ-OUTPUT-004`).

## 2. Planned Day 50 Contracts (Implemented Next)

1. **`backend/app/threat_intelligence/knowledge_contracts.py`:**
   - `APPROVED_TI_SOURCE_INVENTORY` (`ThreatIntelSourceMetadata` covering `mitre_attack_enterprise_stix`, `autosoc_synthetic_ioc_fixture`, `misp_json_feed`, `external_observable_ti_providers`, `verified_threat_reports_playbooks`).
   - `CanonicalIOCRecord`, `IOCInputRecord`, `IOCSourceProvenance`, `normalize_ioc_value` covering IPv4/IPv6 (default non-malicious private/reserved guard), Domain, URL (path/query case preservation), and File Hash (`md5`/`sha1`/`sha256` lossless canonicalization).
   - Shared DJ & Shreyash DTOs: `IOCListItemDTO`, `IOCDetailDTO`, `IOCListResponse`, `ThreatIntelSourceStatusDTO`, `ThreatIntelKnowledgeChunkContract`, `QdrantPayloadFilterContract`.
2. **`backend/app/mitre/contracts.py`:**
   - Canonical Enterprise tactic dictionary (`TA0001..TA0043`), `normalize_mitre_tactic_id`, `normalize_mitre_technique_id`, `split_mitre_technique_id`, `MitreTacticRecord`, `MitreTechniqueRecord`, `MitreTechniqueDisplayDTO`, and `MitreKnowledgeChunkContract`.
