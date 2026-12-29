# AutoSOC — Week 17 Daily Plan (Pranjal: Phase 5 Security Specialist Agents)

- **Owner:** Pranjal *(Cybersecurity Pipelines, Security Investigation Logic, Threat Intelligence, MITRE ATT&CK & Adversarial Validation)*
- **Phase / Roadmap Position:** Phase 5 — Multi-Agent System | **Week 17** | **Days 113–119** completed (`Days 113–116` centrally integrated at `f964e7e`; `Days 117–119` completed on `feature/pranjal/day117-119`; **Days 120–123 are advisory-only and NOT started**; immutable 36-week / 11-phase roadmap preserved; **Phase 6 explainability, SHAP, Neo4j, and attack graphs are strictly out of scope**)
- **Verified Phase 4 Accepted Baseline:** `develop` / `origin/develop @ 12bb5aa32d05b81f087d9fd17c9fd2c6935e8a48` (`merge: integrate Day 110-112 into develop`), directly incorporating merges `eb1e378` (DJ), `70860e4` (Pranjal), `ac61365` (Shreyash) and final central reconciliation commit `131f519df453212b25a43bedde3671e69b148a3c` (`test(integration): reconcile AutoSOC Phase 4 Days 110-112`, resolving `CAL-REVIEW-110-01`)
- **Active Feature Branch:** `feature/pranjal/day113-116` *(pushed ONLY to `origin/feature/pranjal/day113-116`; zero commits/merges to `develop` or `main`)*
- **Coordination Scope:** DJ owns multi-agent orchestration & backend architecture; Shreyash owns frontend integration; Pranjal owns security specialist contracts, specialist investigation logic under `backend/app/agents/specialists/`, and adversarial validation. Zero edits to `backend/app/agents/__init__.py` or DJ/Shreyash files to ensure conflict-free central integration.

> **Mandatory Governance & Scope Lock:**
> - **Prohibited:** OpenAI integration, enabling production AI, autonomous response/containment actions, unapproved external TI feeds/credentials, unapproved model downloads, Phase 6 explainability/reasoning provenance, SHAP, Neo4j, attack graphs, SQL migrations without approval (`13` untouched migrations `001–012` + `014`), modifying `ChangeLog.md`/`Decisions.md`/`Flow.md`, enabling `EXPERIMENTAL_CITATION_ALIAS_ENABLED`, or altering Phase 4 security controls without a demonstrated defect.
> - **Invariants Preserved:** `action_authorization_granted=False`, server-derived tenant isolation, untrusted telemetry/knowledge isolation, `SEC-ECHO-96-01`/`107-01`/`111-01`/`111-02` secret redaction, `DIV-92-01` alias lock, and honest `STATIC`/`MOCKED`/`FIXTURE`/`LIVE`/`CONTROLLED_LOCAL_SERVER`/`BLOCKED` evidence classification.

---

## 1. Verified Preflight Baseline (`2026-12-28`)

### 1.1 Git Preflight (`STATIC`)
- `develop` & `origin/develop`: `12bb5aa32d05b81f087d9fd17c9fd2c6935e8a48` (`131f519` central reconciliation verified in ancestry).
- `origin` remote heads: `refs/heads/develop` (`12bb5aa`) only — neither DJ nor Shreyash has pushed a Day 113–116 branch yet; Pranjal's modules live cleanly under `backend/app/agents/specialists/` + `docs/security/contracts/Phase5_Specialist_Agent_Coordination_Contract.md` for conflict-free DJ/Shreyash coordination.
- Working tree clean prior to creating `feature/pranjal/day113-116`.

### 1.2 Live Infrastructure, Ollama & Memory Preflight (`LIVE`)
- **Host Physical RAM:** `Total = 16,004.8 MB`, **`Free = 1,798.6 MB`** (`< 3,072 MB` safe threshold for `3.2B` `llama3.2:latest` -> `RAM-HOST-01` active; zero forced loads).
- **Windows Ollama (`0.40.26`):** `INSTALLED_AND_AVAILABLE`, `http://127.0.0.1:11434/api/tags` `HTTP 200`; pre-installed `all-minilm:latest` (`45 MB`, `384d`) and `llama3.2:latest` (`2.0 GB`); `llama3.2:1b` & `nomic-embed-text:latest` absent (`ENV-89-01`, zero pulls).
- **Docker Compose (`5/5` healthy) & `backend/verify.py` (`4/4 OK`):** `postgres 244.26ms`, `redis 1.85ms`, `qdrant 16.08ms`, `kafka 8.55ms`.
- **Qdrant `/collections`:** `[]` (`autosoc_staging_demo_v1` untouched).

---

## 2. Week 17 Master Schedule (`Days 113–116` Execution | `Days 117–119` Advisory Only)

| Day | Classification | Security Specialist Objective | Daily Plan File | Target Commit | Status |
|---|---|---|---|---|---|
| **Day 113** | `ORIGINAL` | Security Specialist-Agent Requirements, Reuse Audit, Shared DJ/Shreyash Coordination Contract & Strict Input/Output Contracts (`backend/app/agents/specialists/contracts.py`) | `docs/security/daily-plans/week17/Day113_Pranjal_Implementation.md` | `feat(agents): define security specialist contracts and validation boundaries` | `COMPLETED` (`5/5 passed`, `65bd25c`) |
| **Day 114** | `ORIGINAL` | Bounded Alert Triage, Threat Intelligence & IOC Investigation Specialists (`backend/app/agents/specialists/triage_ti_ioc.py`) reusing Phase 2–4 enricher/orchestrator/IOC/RAG capabilities | `docs/security/daily-plans/week17/Day114_Pranjal_Implementation.md` | `feat(agents): implement triage threat intel and ioc specialist logic` | `COMPLETED` (`4/4 passed`; `9/9` combined, `312451c`) |
| **Day 115** | `ORIGINAL` | Bounded Log Analysis, Threat Hunting & MITRE ATT&CK Context Specialists (`backend/app/agents/specialists/log_hunt_mitre.py`) distinguishing observed events from suspected behaviors | `docs/security/daily-plans/week17/Day115_Pranjal_Implementation.md` | `feat(agents): implement log analysis hunting and mitre specialist logic` | `COMPLETED` (`4/4 passed`; `13/13` combined, `cde8591`) |
| **Day 116** | `ORIGINAL` | 10-Scenario Adversarial & Cross-Agent Security Test Matrix, Live Ephemeral Qdrant Tenant Verification, Phase 3–4 Regression & Consolidated Report | `docs/security/daily-plans/week17/Day116_Pranjal_Implementation.md` | `test(security): validate specialist agent adversarial and cross-agent boundaries` | `COMPLETED` (`16/16` new; `29/29` D113–116 + `233/233` P3–4 reg) |
| **Day 117** | `ORIGINAL` | Specialist Contract & Security Boundary Audit (`contracts.py` hardening, `SEC-117-01..05` coordination, `test_day117_specialist_contract_security_audit.py`) | Consolidated in `docs/security/integration/day117-119_pranjal_implementation_report.md` | `feature/pranjal/day117-119` | `COMPLETED` (`6/6` new audit tests passed) |
| **Day 118** | `ORIGINAL` | Chained Specialist Handoff Security Boundary & 14-Scenario Adversarial Suite (`handoff_security.py`, `test_day118_chained_specialist_handoff_adversarial.py`) | Consolidated in `docs/security/integration/day117-119_pranjal_implementation_report.md` | `feature/pranjal/day117-119` | `COMPLETED` (`16/16` chained adversarial tests passed) |
| **Day 119** | `ORIGINAL` | Six-Specialist Regression (`71/71` Phase 5 unfiltered + `233/233` Phase 3–4 security regression), Live Qdrant+`all-minilm` Check, Governance Audit & Days 120–123 Advisory Recommendation | Consolidated in `docs/security/integration/day117-119_pranjal_implementation_report.md` | `feature/pranjal/day117-119` | `COMPLETED` (`GOVERNANCE_AUDIT=PASS`; Days 120–123 advisory only, NOT started) |

---

## 3. Existing Phase 1–4 Security Capabilities Reused (Zero Duplication)

- **Event & Detection Contracts (Phase 1–2):** `app.events.schemas`, `app.events.validation`, `app.detection.contracts`, `app.detection.schemas` (`DetectionResult`, `DetectionStatusEnum`).
- **Threat Intelligence & IOC Stack (Phase 2–3):** `app.threat_intelligence.enricher.DeterministicEventEnricher`, `app.threat_intelligence.providers.DeterministicLocalEnrichmentProvider`, `app.threat_intelligence.orchestrator.ThreatIntelOrchestrator`, `app.threat_intelligence.knowledge_contracts` (`normalize_ioc_value`, `compute_canonical_ioc_id`, `IOCTypeEnum`, `APPROVED_TI_SOURCE_INVENTORY`), `app.threat_intelligence.ioc_lifecycle` (`IOCObservationRegistry`, `evaluate_ioc_observation_lifecycle`).
- **MITRE ATT&CK Catalog (Phase 3):** `app.mitre.knowledge.MitreAttackKnowledgeBase` (`14` Enterprise tactics, `64` curated techniques), `app.mitre.contracts` (`normalize_mitre_technique_id`, `normalize_mitre_tactic_id`).
- **RAG, Tenant, Sanitization & Redaction Controls (Phase 3–4):** `app.knowledge.contracts` (`validate_strict_tenant_id`, `RAGMetadataFilter`, `RAGRetrievalStatusEnum`), `app.llm.rag_boundary.LLMRagContextBoundary`, `app.llm.security_evaluation` (`assess_prompt_security`, `PromptInputChannelEnum`, `COMBINED_FORBIDDEN_PAYLOAD_KEYS`), `app.llm.provider_contract.scrub_llm_error_message`, `app.core.threat_sanitization` (`find_forbidden_knowledge_key`, `validate_json_nesting_depth`, `sanitize_untrusted_threat_text`).
