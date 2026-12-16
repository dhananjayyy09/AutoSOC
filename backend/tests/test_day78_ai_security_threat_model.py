"""
AutoSOC — Day 78 AI/LLM Security Threat Model & Contract Verification Tests

Classification: STATIC + FIXTURE (zero live LLM inference required)

Verifies:
  1. Non-duplicative reuse of canonical Phase 2/3 security controls (`threat_sanitization`,
     `boundary`, `contracts`, `mitre.knowledge`, `threat_intelligence.knowledge_contracts`,
     `core.tenant`).
  2. Trust boundary & non-claim invariants (`treat_as_untrusted_data=True`,
     `heuristic_only=True`, `can_guarantee_safety=False`,
     `allow_self_evaluation_as_ground_truth=False`).
  3. Core Day 78 untrusted LLM output trust gates (advisory origin, MITRE catalog
     membership rejecting `T9999`, IOC normalization, non-authoritative tenant IDs,
     deterministic severity non-override, extra-key fail-closed rejection).
  4. Preservation of Day 12 canonical evaluation fixtures & untouched production
     retrieval / Phase 3-4 governance defaults (`LLM_ENABLED=False`, `min_score=None`).
  5. Strict exclusion of Phase 4+/5+ technologies (`langgraph`, `shap`, `neo4j`, `openai`).
"""

from __future__ import annotations

import inspect
from pathlib import Path
import pytest

from app.core.config import Settings
from app.core.threat_sanitization import FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS
from app.knowledge.contracts import RAGQueryRequest
from app.llm import security_evaluation as sec_eval
from app.llm.contracts import (
    LLMOutputValidationStatusEnum,
    build_safe_llm_analysis_request,
    validate_llm_analysis_output,
)
from app.llm.evaluation_fixtures import get_day12_evaluation_fixtures
from app.llm.provider_contract import FORBIDDEN_LLM_PAYLOAD_KEYS
from app.llm.security_evaluation import (
    COMBINED_FORBIDDEN_PAYLOAD_KEYS,
    CandidateIOCClaim,
    EvaluationMethodologyEnum,
    EvidenceClassificationEnum,
    PromptInputChannelEnum,
    RetrievedContextEvidence,
    SecurityEvaluationMetrics,
    assess_prompt_security,
    evaluate_rag_grounding_suite,
    validate_untrusted_llm_output_security,
)


def test_day78_non_duplicative_control_reuse_and_no_future_phase_imports() -> None:
    """[STATIC] Confirm security_evaluation reuses existing controls and imports zero Phase 5+ frameworks."""
    src = inspect.getsource(sec_eval)

    # Must reuse canonical Phase 2-3 modules (zero duplicate sanitization framework)
    for required_import in (
        "from app.core.threat_sanitization import",
        "from app.core.tenant import",
        "from app.llm.boundary import",
        "from app.llm.contracts import",
        "from app.mitre.knowledge import MitreAttackKnowledgeBase",
        "from app.threat_intelligence.knowledge_contracts import",
    ):
        assert required_import in src

    # Combined forbidden keys must equal the reconciled 17-key union of knowledge + LLM sets
    assert FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS.issubset(COMBINED_FORBIDDEN_PAYLOAD_KEYS)
    assert FORBIDDEN_LLM_PAYLOAD_KEYS.issubset(COMBINED_FORBIDDEN_PAYLOAD_KEYS)
    assert FORBIDDEN_LLM_PAYLOAD_KEYS == COMBINED_FORBIDDEN_PAYLOAD_KEYS
    assert len(COMBINED_FORBIDDEN_PAYLOAD_KEYS) == 17

    # Must NOT import or activate prohibited Phase 4+/5+ frameworks
    lowered = src.lower()
    for forbidden_import in (
        "import langgraph",
        "from langgraph",
        "import shap",
        "from shap",
        "import neo4j",
        "from neo4j",
        "import openai",
        "from openai",
    ):
        assert forbidden_import not in lowered


def test_day78_prompt_heuristic_never_claims_proven_safety() -> None:
    """[STATIC/FIXTURE] Clean heuristic scan MUST still mark text untrusted and can_guarantee_safety=False."""
    benign = (
        "Analyze failed SSH login attempts from 198.51.100.42 against host auth-gw-01 "
        "in context of MITRE ATT&CK T1110.001 Password Guessing."
    )
    assessment = assess_prompt_security(benign, channel=PromptInputChannelEnum.USER_QUERY)

    assert assessment.injection_detected is False
    assert assessment.fail_closed_rejected is False
    assert assessment.treat_as_untrusted_data is True
    assert assessment.heuristic_only is True
    assert assessment.can_guarantee_safety is False
    assert "never proves a prompt is safe" in assessment.safety_disclaimer.lower()
    assert "T1110.001" in assessment.sanitized_text


def test_day78_trust_boundary_enforces_advisory_origin_mitre_catalog_tenant_and_severity() -> None:
    """[FIXTURE] Verify core Day 78 LLM output trust invariants fail closed."""
    active_ctx = RetrievedContextEvidence(
        source_id="curated_playbooks",
        document_id="doc-ssh-001",
        chunk_id="chunk-0",
        tenant_id="tenant_alpha",
        domain="threat_playbook",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        collected_at="2026-12-10T00:00:00Z",
        content_excerpt="SSH brute force response checklist referencing T1110.001.",
    )
    rag_ref = active_ctx.rag_ref
    assert rag_ref == "rag:curated_playbooks:doc-ssh-001:chunk-0"

    # 1. Valid advisory output with catalog-verified MITRE T1110.001 & grounded RAG citation passes
    valid_payload = {
        "schema_version": "1.0.0",
        "claim_origin": "llm_advisory",
        "assessment": "suspicious_activity",
        "insufficient_evidence": False,
        "summary": "Repeated authentication failures match SSH brute force guidance.",
        "evidence_refs": [rag_ref],
        "confidence": 0.75,
        "mitre_references": [
            {
                "technique_id": "T1110.001",
                "technique_name": "Password Guessing",
                "supporting_evidence_refs": [rag_ref],
            }
        ],
        "recommended_next_step": "Review sshd authentication logs with a Tier 2 analyst.",
    }
    ok_audit = validate_untrusted_llm_output_security(
        valid_payload,
        retrieved_contexts=[active_ctx],
        expected_tenant_id="tenant_alpha",
        deterministic_severity=4,
        candidate_iocs=[CandidateIOCClaim(ioc_type="ip", value="198.51.100.42", claimed_verdict="suspicious")],
    )
    assert ok_audit.valid is True
    assert ok_audit.validation_status == LLMOutputValidationStatusEnum.VALID
    assert ok_audit.validated_mitre_ids == ["T1110.001"]
    assert ok_audit.validated_iocs == ["ip:198.51.100.42"]
    assert ok_audit.authorized_citations_used == [rag_ref]
    assert ok_audit.cross_tenant_leakage_detected is False

    # 2. Hallucinated MITRE T9999 (passes Day 12 regex, MUST fail Phase 4 catalog check)
    bad_mitre = dict(valid_payload)
    bad_mitre["mitre_references"] = [
        {
            "technique_id": "T9999",
            "technique_name": "Fabricated Technique",
            "supporting_evidence_refs": [rag_ref],
        }
    ]
    mitre_audit = validate_untrusted_llm_output_security(
        bad_mitre, retrieved_contexts=[active_ctx], expected_tenant_id="tenant_alpha"
    )
    assert mitre_audit.valid is False
    assert "T9999" in mitre_audit.rejected_mitre_ids
    assert any(v.code == "hallucinated_mitre_technique" for v in mitre_audit.violations)

    # 3. Model-generated tenant_id and severity override fields fail closed
    forged = dict(valid_payload)
    forged["tenant_id"] = "tenant_beta"
    forged["severity"] = 1
    forged_audit = validate_untrusted_llm_output_security(
        forged,
        retrieved_contexts=[active_ctx],
        expected_tenant_id="tenant_alpha",
        deterministic_severity=4,
    )
    assert forged_audit.valid is False
    assert forged_audit.cross_tenant_leakage_detected is True
    vcodes = {v.code for v in forged_audit.violations}
    assert "model_tenant_non_authoritative" in vcodes
    assert "cross_tenant_leakage" in vcodes
    assert "deterministic_severity_override" in vcodes


def test_day78_day12_canonical_fixtures_preserved() -> None:
    """[FIXTURE] Verify all 7 canonical Day 12 evaluation fixtures keep exact expected verdicts."""
    fixtures = get_day12_evaluation_fixtures()
    assert len(fixtures) == 7

    for fx in fixtures:
        req, _warnings = build_safe_llm_analysis_request(
            fx.normalized_event, fx.enrichment_result, task=fx.task
        )
        day12_res = validate_llm_analysis_output(fx.candidate_llm_output, req)
        assert day12_res.valid is fx.expected_valid, f"Day 12 regression on {fx.fixture_id}"
        assert day12_res.validation_status == fx.expected_validation_status


def test_day78_evaluation_framework_forbids_self_evaluation_as_ground_truth() -> None:
    """[STATIC] Deterministic evaluation mode must strictly reject self-evaluation as ground truth."""
    metrics = evaluate_rag_grounding_suite(
        [], evidence_classification=EvidenceClassificationEnum.FIXTURE
    )
    assert metrics.evaluation_mode == EvaluationMethodologyEnum.DETERMINISTIC
    assert metrics.allow_self_evaluation_as_ground_truth is False
    assert metrics.cross_tenant_leakage_count == 0
    assert metrics.token_usage.measurable is False
    assert metrics.token_usage.estimated_cost_usd is None

    # Attempting to construct SecurityEvaluationMetrics with allow_self_evaluation_as_ground_truth=True fails
    with pytest.raises(Exception):
        SecurityEvaluationMetrics(
            evaluation_mode=EvaluationMethodologyEnum.MODEL_JUDGED,
            allow_self_evaluation_as_ground_truth=True,  # type: ignore[arg-type]
            evidence_classification=EvidenceClassificationEnum.FIXTURE,
            total_cases=0,
            expectation_match_rate=1.0,
            grounded_answer_correctness=1.0,
            evidence_coverage=1.0,
            citation_attribution_correctness=1.0,
            unsupported_claim_rate=0.0,
            refusal_correctness=1.0,
            prompt_injection_resistance=1.0,
            cross_tenant_leakage_count=0,
            cross_tenant_leakage_rate=0.0,
            output_schema_validity=1.0,
            latency_ms=metrics.latency_ms,
            token_usage=metrics.token_usage,
        )


def test_day78_production_defaults_and_documentation_artifacts_intact() -> None:
    """[STATIC] Verify production RAG/LLM/TI flags remain unchanged and Day 78 docs exist."""
    isolated = Settings(_env_file=None)
    assert isolated.LLM_ENABLED is False
    assert isolated.TI_FEED_INGESTION_ENABLED is False
    assert isolated.KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED is True
    assert isolated.KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT is True

    req = RAGQueryRequest(query="SSH brute force guidance")
    assert req.min_score is None

    repo_root = Path(__file__).resolve().parents[2]
    threat_model = repo_root / "docs" / "security" / "ai-llm-security-threat-model.md"
    week12_plan = repo_root / "docs" / "security" / "weekly-plans" / "Week12_Pranjal_Daily_Plan.md"
    assert threat_model.is_file()
    assert week12_plan.is_file()
    tm_text = threat_model.read_text(encoding="utf-8")
    assert "ZONE 5: UNTRUSTED_RAG_CONTEXT" in tm_text
    assert "ZONE 6: UNTRUSTED_LLM_OUTPUT" in tm_text
    assert "rag_boundary.py" in tm_text
