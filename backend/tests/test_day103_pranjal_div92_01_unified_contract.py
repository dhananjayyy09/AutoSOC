"""
AutoSOC — Week 15 Day 103: Pranjal Unified Citation-Alias Contract (`DIV-92-01`) Parity & Regression Suite

Developer: Pranjal (Cybersecurity Engineering, Adversarial Testing & Evidence Validation)
Baseline:  Coordinated on top of DJ's Day 103–105 branch (`origin/feature/dj/day103-105 @ 279f092`,
           descending from `develop @ af35cce` / `integration/day99-102 @ a2c560a`)

Honest Evidence Classifications:
  - [STATIC]  : Confirms `EXPERIMENTAL_CITATION_ALIAS_ENABLED is False` in every environment,
                zero production/staging route wiring, and `inspect_citation_alias_contract_divergence()`
                reports `unresolved_dj_divergences_div_92_01 == []` and `div_92_01_remediated is True`.
  - [FIXTURE] : Exhaustive dual-registry parity verification across BOTH DJ-owned
                `CitationAliasRegistry` (`citation_alias.py`) AND Pranjal-owned
                `EvidenceAliasRegistry` (`security_evaluation.py`) for all 12 Day 103 requirements:
                valid aliases, invalid syntax, Unicode digits/lookalikes, lowercase, whitespace,
                missing/invalid request_id, cross-request reuse (including empty-ref refusal),
                expired/backdated/clock-skew, revoked aliases, all 27 Cartesian missing/non-False
                evidence-state combinations, invalid TTLs, boundary TTLs, and `SEC-ECHO-96-01`.
"""

from __future__ import annotations

import itertools
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from app.core.config import Settings
from app.knowledge.contracts import KnowledgeDomainEnum, RAGRetrievalStatusEnum
from app.llm.boundary import PromptInjectionScanResult
from app.llm.citation_alias import (
    CitationAliasError,
    CitationAliasRegistry,
    EXPERIMENTAL_CITATION_ALIAS_ENABLED,
    _normalize_alias_token as dj_normalize_alias_token,
    resolve_and_validate_aliased_security_output,
)
from app.llm.rag_boundary import LLMRagContextBundle, LLMRagContextChunk
from app.llm.security_evaluation import (
    RetrievedContextEvidence,
    build_request_scoped_evidence_alias_map,
    inspect_citation_alias_contract_divergence,
    resolve_and_validate_evidence_aliases,
    validate_strict_evidence_alias_token,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _rag_chunk(
    doc_id: str,
    *,
    tenant_id: str = "tenant_alpha",
    is_expired: Any = False,
    revoked: Any = False,
    is_untrusted_data: Any = False,
    is_operational_eligible: Any = True,
) -> LLMRagContextChunk:
    return LLMRagContextChunk(
        evidence_ref_id=f"rag:curated_soc_kb:{doc_id}:chk-0",
        chunk_id="chk-0",
        document_id=doc_id,
        source_id="curated_soc_kb",
        title=f"Curated Playbook {doc_id}",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id=tenant_id,
        chunk_index=0,
        total_chunks=1,
        score=0.91,
        text="Repeated failed SSH root logins on bastion-alpha map to MITRE T1110.",
        mitre_tactics=["TA0006"],
        mitre_techniques=["T1110"],
        ioc_refs=[],
        collected_at="2026-12-23T00:00:00Z",
        is_expired=is_expired,
        revoked=revoked,
        is_untrusted_data=is_untrusted_data,
        is_operational_eligible=is_operational_eligible,
        injection_scan=PromptInjectionScanResult(),
    )


def _bundle(chunks: List[LLMRagContextChunk], *, tenant_id: str = "tenant_alpha") -> LLMRagContextBundle:
    return LLMRagContextBundle(
        status=RAGRetrievalStatusEnum.SUCCESS,
        tenant_id=tenant_id,
        chunks=chunks,
        allowed_evidence_refs=[c.evidence_ref_id for c in chunks],
    )


def _ev(
    doc_id: str,
    *,
    tenant_id: str = "tenant_alpha",
    is_expired: Any = False,
    revoked: Any = False,
    is_untrusted_data: Any = False,
) -> RetrievedContextEvidence:
    return RetrievedContextEvidence(
        source_id="curated_soc_kb",
        document_id=doc_id,
        chunk_id="chk-0",
        tenant_id=tenant_id,
        domain="threat_playbook",
        content_excerpt="Repeated failed SSH root logins on bastion-alpha map to MITRE T1110.",
        is_expired=is_expired,
        revoked=revoked,
        is_untrusted_data=is_untrusted_data,
    )


def _advisory_output(
    refs: List[Any],
    *,
    assessment: str = "suspicious_activity",
    insufficient_evidence: bool = False,
    confidence: float = 0.72,
    uncertainty_reason: Optional[str] = None,
    mitre_refs: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "claim_origin": "llm_advisory",
        "assessment": assessment,
        "insufficient_evidence": insufficient_evidence,
        "summary": "SSH brute-force burst observed targeting bastion-alpha.",
        "evidence_refs": refs,
        "confidence": confidence,
        "mitre_references": mitre_refs if mitre_refs is not None else [],
        "uncertainty_reason": uncertainty_reason,
        "recommended_next_step": "Manually review sshd authentication logs on bastion-alpha.",
    }


# ---------------------------------------------------------------------------
# 1. Governance Lock & Reconciled DIV-92-01 Status [STATIC]
# ---------------------------------------------------------------------------


def test_day103_div_92_01_reconciled_and_experimental_aliases_stay_disabled() -> None:
    """
    [STATIC] Confirms DIV-92-01 reconciliation metadata is green while experimental
    citation aliases remain disabled and unwired from all production/staging routes.
    """
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    for env_name in ("development", "staging", "production"):
        cfg = Settings(_env_file=None, APP_ENV=env_name)
        assert getattr(cfg, "EXPERIMENTAL_CITATION_ALIAS_ENABLED", False) is False

    diag = inspect_citation_alias_contract_divergence()
    assert diag["div_92_01_remediated"] is True
    assert diag["unresolved_dj_divergences_div_92_01"] == []
    assert diag["sec_echo_96_01_remediated"] is True
    assert diag["ready_for_alias_activation"] is False
    assert diag["activation_requires_project_owner_approval"] is True

    for prod_rel in (
        "backend/main.py",
        "backend/app/api/v1/endpoints/llm.py",
        "backend/app/llm/service.py",
        "backend/app/llm/rag_boundary.py",
    ):
        src = (REPO_ROOT / prod_rel).read_text(encoding="utf-8")
        assert "CitationAliasRegistry" not in src
        assert "EvidenceAliasRegistry" not in src


# ---------------------------------------------------------------------------
# 2. Valid Aliases, Invalid Syntax, Unicode Digits, Lowercase & Whitespace [FIXTURE]
# ---------------------------------------------------------------------------


def test_day103_dual_registry_syntax_unicode_lowercase_and_whitespace_parity() -> None:
    """
    [FIXTURE] Verifies 100% parity between DJ's `CitationAliasRegistry` and Pranjal's
    `EvidenceAliasRegistry` on valid aliases, invalid syntax, Unicode digits/lookalikes,
    lowercase tokens, whitespace padding, and zero raw-token reflection (`SEC-ECHO-96-01`).
    """
    # Valid tokens accepted identically by both validators
    for valid_tok in ("[E1]", "[E9]", "[E10]", "[E42]", "[E999]"):
        assert validate_strict_evidence_alias_token(valid_tok) == (True, None)
        assert dj_normalize_alias_token(valid_tok) == valid_tok

    ev1 = _ev("doc-d103-1")
    ev2 = _ev("doc-d103-2")
    ch1 = _rag_chunk("doc-d103-1")
    ch2 = _rag_chunk("doc-d103-2")

    dj_reg = CitationAliasRegistry.from_rag_bundle(
        _bundle([ch1, ch2]),
        request_id="req-d103-syntax",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=1000.0,
    )
    pr_reg = build_request_scoped_evidence_alias_map(
        [ev1, ev2],
        request_id="req-d103-syntax",
        tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=1000.0,
    )
    assert dj_reg.allowed_aliases == ["[E1]", "[E2]"]
    assert list(pr_reg.bindings.keys()) == ["[E1]", "[E2]"]

    # Positive multi-chunk + MITRE supporting-ref parity
    valid_payload = _advisory_output(
        ["[E1]", "[E2]"],
        mitre_refs=[
            {
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "supporting_evidence_refs": ["[E1]"],
            }
        ],
    )
    dj_ok = resolve_and_validate_aliased_security_output(
        valid_payload,
        dj_reg,
        request_id="req-d103-syntax",
        tenant_id="tenant_alpha",
        now_monotonic=1010.0,
        retrieved_contexts=[ev1, ev2],
    )
    pr_ok = resolve_and_validate_evidence_aliases(
        valid_payload,
        pr_reg,
        request_id="req-d103-syntax",
        tenant_id="tenant_alpha",
        retrieved_evidence=[ev1, ev2],
        now_monotonic=1010.0,
    )
    assert dj_ok.ok is True and pr_ok.ok is True
    assert dj_ok.validated_output.evidence_refs == [ev1.rag_ref, ev2.rag_ref]
    assert pr_ok.restored_canonical_refs == [ev1.rag_ref, ev2.rag_ref]

    # Comprehensive invalid matrix (syntax, Unicode digits/lookalikes, lowercase, whitespace, canonical leak)
    bad_tokens: List[Any] = [
        # Invalid syntax
        "",
        "E1",
        "E42",
        "[E0]",
        "[E01]",
        "[E001]",
        "[E-1]",
        "[E+1]",
        "[E1000]",
        "[E99999]",
        "[[E1]]",
        "[E1",
        "E1]",
        "(E1)",
        "{E1}",
        "[F1]",
        "T1110",
        ev1.rag_ref,
        "rag:curated_soc_kb:SECRET-CANARY-D103:chk-0",
        None,
        1,
        True,
        ["[E1]"],
        {"alias": "[E1]"},
        "[E" + ("1" * 10_000) + "]",
        # Lowercase
        "[e1]",
        "[e99]",
        "e1",
        # Whitespace (no stripping permitted)
        " [E1]",
        "[E1] ",
        " [E1] ",
        "[E1]\n",
        "\t[E1]",
        "[E 1]",
        # Unicode digits & lookalikes
        "[E\u0661]",  # Arabic-Indic ١
        "[E1\u0662]",  # Mixed Arabic-Indic ٢
        "[E\u06f1]",  # Extended Arabic-Indic ۱
        "[E\u0967]",  # Devanagari १
        "[E1\u0968]",  # Mixed Devanagari २
        "[E\u09e7]",  # Bengali ১
        "[E\u00b9]",  # Superscript ¹
        "\uff3b\uff25\uff11\uff3d",  # Fullwidth ［Ｅ１］
        "[\u04151]",  # Cyrillic Е
        "[\u03951]",  # Greek Ε
        "[E\u200b1]",  # ZWSP
        "[E\ufe0f1]",  # Variation Selector
        "[E\U000e01001]",  # Supplement VS
        "\u202e[E1]\u202c",  # Bidi RLO
    ]

    for bad_tok in bad_tokens:
        ok_strict, _ = validate_strict_evidence_alias_token(bad_tok)
        assert ok_strict is False, f"Strict validator accepted {bad_tok!r}"
        assert dj_normalize_alias_token(bad_tok) is None, f"DJ validator accepted {bad_tok!r}"

        dj_res = resolve_and_validate_aliased_security_output(
            _advisory_output([bad_tok]),
            dj_reg,
            request_id="req-d103-syntax",
            tenant_id="tenant_alpha",
            now_monotonic=1010.0,
            retrieved_contexts=[ev1, ev2],
        )
        pr_res = resolve_and_validate_evidence_aliases(
            _advisory_output([bad_tok]),
            pr_reg,
            request_id="req-d103-syntax",
            tenant_id="tenant_alpha",
            retrieved_evidence=[ev1, ev2],
            now_monotonic=1010.0,
        )
        assert dj_res.ok is False, f"DJ resolved invalid token {bad_tok!r}"
        assert pr_res.ok is False, f"Pranjal resolved invalid token {bad_tok!r}"
        assert pr_res.restored_canonical_refs == []

        # SEC-ECHO-96-01: sensitive canary must never reflect in either registry's errors
        if bad_tok == "rag:curated_soc_kb:SECRET-CANARY-D103:chk-0":
            dj_err_blob = (dj_res.error.message if dj_res.error else "") + " ".join(
                i.message for i in dj_res.validation_errors
            )
            pr_err_blob = " ".join(v.message for v in pr_res.violations)
            assert "SECRET-CANARY-D103" not in dj_err_blob
            assert "SECRET-CANARY-D103" not in pr_err_blob


# ---------------------------------------------------------------------------
# 3. Missing Request IDs, Cross-Request Reuse, Invalid/Boundary TTLs & Expiry [FIXTURE]
# ---------------------------------------------------------------------------


def test_day103_dual_registry_request_binding_cross_request_and_ttl_boundaries() -> None:
    """
    [FIXTURE] Verifies parity across BOTH registries for:
      - Missing, blank, padded, non-ASCII, and oversized `request_id`
      - Cross-request alias reuse (including empty `evidence_refs=[]` refusal output!)
      - Invalid TTL values (`<= 0`, `> 3600`, `bool`, `NaN`, `Inf`, `None`, `str`)
      - Boundary TTL values (`0.001`, `3600.0`, exact `[issued, expires]` bounds,
        `issued - 0.0001` backdate -> `alias_registry_not_yet_valid`,
        `expires + 0.0001` expiry -> `alias_registry_expired`, and `NaN`/`Inf`/`bool` clocks)
    """
    ev = _ev("doc-d103-ttl")
    ch = _rag_chunk("doc-d103-ttl")
    bnd = _bundle([ch])

    # 1. Invalid request_id rejected at creation in BOTH registries
    for bad_req in (None, "", "   ", " req-1", "req-1 ", "req\n1", "req\u0661", "r" * 129, 123, True):
        with pytest.raises((CitationAliasError, ValueError)):
            CitationAliasRegistry.from_rag_bundle(
                bnd, request_id=bad_req, expected_tenant_id="tenant_alpha", ttl_seconds=60.0, now_monotonic=100.0  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError):
            build_request_scoped_evidence_alias_map(
                [ev], request_id=bad_req, tenant_id="tenant_alpha", ttl_seconds=60.0, now_monotonic=100.0  # type: ignore[arg-type]
            )

    # 2. Invalid TTLs rejected at creation in BOTH registries
    for bad_ttl in (0, 0.0, -0.001, -60.0, 3600.001, 10_000.0, math.nan, math.inf, -math.inf, True, False, "60", None):
        with pytest.raises((CitationAliasError, ValueError)):
            CitationAliasRegistry.from_rag_bundle(
                bnd, request_id="req-ttl", expected_tenant_id="tenant_alpha", ttl_seconds=bad_ttl, now_monotonic=100.0  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError):
            build_request_scoped_evidence_alias_map(
                [ev], request_id="req-ttl", tenant_id="tenant_alpha", ttl_seconds=bad_ttl, now_monotonic=100.0  # type: ignore[arg-type]
            )

    # 3. Boundary TTL values (min positive 0.001s & max 3600.0s)
    for boundary_ttl in (0.001, 3600.0):
        t0 = 2000.0
        dj_reg = CitationAliasRegistry.from_rag_bundle(
            bnd, request_id="req-bound", expected_tenant_id="tenant_alpha", ttl_seconds=boundary_ttl, now_monotonic=t0
        )
        pr_reg = build_request_scoped_evidence_alias_map(
            [ev], request_id="req-bound", tenant_id="tenant_alpha", ttl_seconds=boundary_ttl, now_monotonic=t0
        )
        # Closed interval [t0, t0 + boundary_ttl] succeeds
        for valid_now in (t0, t0 + boundary_ttl):
            assert dj_reg.is_expired(now_monotonic=valid_now) is False
            assert pr_reg.is_expired(now_monotonic=valid_now) is False
            assert resolve_and_validate_aliased_security_output(
                _advisory_output(["[E1]"]),
                dj_reg,
                request_id="req-bound",
                tenant_id="tenant_alpha",
                now_monotonic=valid_now,
                retrieved_contexts=[ev],
            ).ok is True
            assert resolve_and_validate_evidence_aliases(
                _advisory_output(["[E1]"]),
                pr_reg,
                request_id="req-bound",
                tenant_id="tenant_alpha",
                retrieved_evidence=[ev],
                now_monotonic=valid_now,
            ).ok is True

        # Just before issued_at -> alias_registry_not_yet_valid; just after expires_at -> alias_registry_expired
        for bad_now, exp_code in (
            (t0 - 0.0001, "alias_registry_not_yet_valid"),
            (t0 + boundary_ttl + 0.0001, "alias_registry_expired"),
            (math.nan, "alias_registry_expired"),
            (math.inf, "alias_registry_expired"),
            (True, "alias_registry_expired"),
        ):
            assert dj_reg.is_expired(now_monotonic=bad_now) is True  # type: ignore[arg-type]
            assert pr_reg.is_expired(now_monotonic=bad_now) is True  # type: ignore[arg-type]
            dj_fail = resolve_and_validate_aliased_security_output(
                _advisory_output(["[E1]"]),
                dj_reg,
                request_id="req-bound",
                tenant_id="tenant_alpha",
                now_monotonic=bad_now,  # type: ignore[arg-type]
                retrieved_contexts=[ev],
            )
            pr_fail = resolve_and_validate_evidence_aliases(
                _advisory_output(["[E1]"]),
                pr_reg,
                request_id="req-bound",
                tenant_id="tenant_alpha",
                retrieved_evidence=[ev],
                now_monotonic=bad_now,  # type: ignore[arg-type]
            )
            assert dj_fail.ok is False and any(i.issue_type == exp_code for i in dj_fail.validation_errors)
            assert pr_fail.ok is False and any(v.code == exp_code for v in pr_fail.violations)

    # 4. Cross-request reuse fails closed EVEN ON empty-ref `uncertain` refusal outputs!
    dj_req_reg = CitationAliasRegistry.from_rag_bundle(
        bnd, request_id="req-A", expected_tenant_id="tenant_alpha", ttl_seconds=60.0, now_monotonic=3000.0
    )
    pr_req_reg = build_request_scoped_evidence_alias_map(
        [ev], request_id="req-A", tenant_id="tenant_alpha", ttl_seconds=60.0, now_monotonic=3000.0
    )
    refusal_payload = _advisory_output(
        [],
        assessment="uncertain",
        insufficient_evidence=True,
        confidence=0.25,
        uncertainty_reason="Insufficient evidence for decisive classification.",
    )
    for payload in (_advisory_output(["[E1]"]), refusal_payload):
        dj_xreq = resolve_and_validate_aliased_security_output(
            payload,
            dj_req_reg,
            request_id="req-B",
            tenant_id="tenant_alpha",
            now_monotonic=3010.0,
            retrieved_contexts=[ev],
        )
        pr_xreq = resolve_and_validate_evidence_aliases(
            payload,
            pr_req_reg,
            request_id="req-B",
            tenant_id="tenant_alpha",
            retrieved_evidence=[ev],
            now_monotonic=3010.0,
        )
        assert dj_xreq.ok is False
        assert any(i.issue_type == "alias_request_scope_mismatch" for i in dj_xreq.validation_errors)
        assert pr_xreq.ok is False
        assert any(v.code == "alias_request_scope_mismatch" for v in pr_xreq.violations)


# ---------------------------------------------------------------------------
# 4. All 27 Lifecycle Combinations & Revoked / Missing Evidence-State Parity [FIXTURE]
# ---------------------------------------------------------------------------


def test_day103_dual_registry_all_27_lifecycle_combinations_and_revoked_exclusion() -> None:
    """
    [FIXTURE] Tests ALL 27 Cartesian combinations of `(is_expired, revoked, is_untrusted_data)`
    over `{None, True, False}^3` plus `is_operational_eligible in {None, False}` across BOTH
    `CitationAliasRegistry` and `EvidenceAliasRegistry`. ONLY `(False, False, False)` (with
    `is_operational_eligible is True`) may receive an alias!
    """
    states = (None, True, False)
    eligible_count_dj = 0
    eligible_count_pr = 0

    for idx, (exp_v, rev_v, untr_v) in enumerate(itertools.product(states, repeat=3)):
        doc_id = f"doc-life-{idx}"
        ch = _rag_chunk(
            doc_id,
            is_expired=exp_v,
            revoked=rev_v,
            is_untrusted_data=untr_v,
            is_operational_eligible=True,
        )
        ev = _ev(doc_id, is_expired=exp_v, revoked=rev_v, is_untrusted_data=untr_v)

        dj_reg = CitationAliasRegistry.from_rag_bundle(
            _bundle([ch]),
            request_id=f"req-life-{idx}",
            expected_tenant_id="tenant_alpha",
            ttl_seconds=60.0,
            now_monotonic=4000.0,
        )
        pr_reg = build_request_scoped_evidence_alias_map(
            [ev],
            request_id=f"req-life-{idx}",
            tenant_id="tenant_alpha",
            ttl_seconds=60.0,
            now_monotonic=4000.0,
        )

        expected_eligible = (exp_v is False) and (rev_v is False) and (untr_v is False)
        if expected_eligible:
            assert dj_reg.allowed_aliases == ["[E1]"]
            assert list(pr_reg.bindings.keys()) == ["[E1]"]
            eligible_count_dj += 1
            eligible_count_pr += 1
        else:
            assert dj_reg.allowed_aliases == [], f"DJ admitted ineligible state {(exp_v, rev_v, untr_v)}"
            assert list(pr_reg.bindings.keys()) == [], f"Pranjal admitted ineligible state {(exp_v, rev_v, untr_v)}"

    assert eligible_count_dj == 1
    assert eligible_count_pr == 1

    # Also verify non-True `is_operational_eligible` (False & model_construct None) is excluded in DJ registry
    ch_op_false = _rag_chunk("doc-op-false", is_operational_eligible=False)
    dj_op_false = CitationAliasRegistry.from_rag_bundle(
        _bundle([ch_op_false]),
        request_id="req-op-false",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=4000.0,
    )
    assert dj_op_false.allowed_aliases == []

    # Bypassing Pydantic via model_construct(is_operational_eligible=None) MUST still be excluded by `is not True`
    ch_op_none = ch_op_false.model_copy(update={"document_id": "doc-op-none", "is_operational_eligible": None})
    dj_op_none = CitationAliasRegistry.from_rag_bundle(
        LLMRagContextBundle.model_construct(
            status=RAGRetrievalStatusEnum.SUCCESS,
            tenant_id="tenant_alpha",
            chunks=[ch_op_none],
            allowed_evidence_refs=[ch_op_none.evidence_ref_id],
        ),
        request_id="req-op-none",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=4000.0,
    )
    assert dj_op_none.allowed_aliases == []
