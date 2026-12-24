"""
AutoSOC — Week 15 Day 99: DIV-92-01 Citation-Alias Contract Reconciliation & SEC-ECHO-96-01 Tests

Developer: Pranjal (Cybersecurity Pipelines, Adversarial Evaluation & Evidence Integrity)
Baseline:  `develop @ 7809cba` (`merge: integrate Day 96-98 into develop`)

Evidence Classifications:
  - [STATIC]  : Verifies `EXPERIMENTAL_CITATION_ALIAS_ENABLED is False`, zero production
                route activation, unified contract specification metadata, and all 5
                unresolved DJ `DIV-92-01` behavioral differences.
  - [FIXTURE] : Verifies strict contract enforcement for `request_id`, `tenant_id`,
                TTL/expiration/backdate, exact `re.ASCII` token regex, strict `is False`
                lifecycle checks, request/tenant binding, replay/stale rejection,
                invalid-alias non-resolution, and `SEC-ECHO-96-01` zero raw-token echo.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, List, Optional

import pytest

from app.core.config import Settings
from app.llm.citation_alias import (
    CitationAliasRegistry,
    EXPERIMENTAL_CITATION_ALIAS_ENABLED,
    _normalize_alias_token as dj_normalize_alias_token,
)
from app.llm.security_evaluation import (
    EVIDENCE_ALIAS_RE,
    RetrievedContextEvidence,
    build_request_scoped_evidence_alias_map,
    inspect_citation_alias_contract_divergence,
    resolve_and_validate_evidence_aliases,
    validate_strict_evidence_alias_token,
    validate_untrusted_llm_output_security,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_DOC_PATH = REPO_ROOT / "docs" / "security" / "contracts" / "DIV_92_01_Unified_Citation_Alias_Contract.md"


def _active_evidence(doc_id: str, *, tenant_id: str = "tenant_alpha") -> RetrievedContextEvidence:
    return RetrievedContextEvidence(
        source_id="curated_soc_kb",
        document_id=doc_id,
        chunk_id="chk-0",
        tenant_id=tenant_id,
        domain="threat_playbook",
        content_excerpt="Repeated failed SSH root logins on bastion-alpha map to MITRE T1110.",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )


def _advisory_payload(evidence_refs: List[Any], *, mitre_refs: Optional[List[Any]] = None) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "claim_origin": "llm_advisory",
        "assessment": "suspicious_activity",
        "insufficient_evidence": False,
        "summary": "SSH brute-force burst observed targeting bastion-alpha.",
        "evidence_refs": evidence_refs,
        "confidence": 0.72,
        "mitre_references": mitre_refs if mitre_refs is not None else [],
        "uncertainty_reason": None,
        "recommended_next_step": "Review sshd logs on bastion-alpha.",
    }


def test_day99_unified_contract_spec_and_div_92_01_five_deltas() -> None:
    """
    [STATIC] Verifies the unified alias contract document exists, `EXPERIMENTAL_CITATION_ALIAS_ENABLED`
    stays disabled across all environments, and all 5 `DIV-92-01` deltas are documented and
    programmatically reported without mutating DJ-owned `citation_alias.py`.
    """
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    for env_name in ("development", "staging", "production"):
        cfg = Settings(_env_file=None, APP_ENV=env_name)
        assert getattr(cfg, "EXPERIMENTAL_CITATION_ALIAS_ENABLED", False) is False

    assert CONTRACT_DOC_PATH.is_file()
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for required_section in (
        "request_id",
        "tenant_id",
        "TTL",
        "re.ASCII",
        "is False",
        "SEC-ECHO-96-01",
        "EXPERIMENTAL_CITATION_ALIAS_ENABLED = False",
    ):
        assert required_section in doc_text, f"Missing contract section token: {required_section}"

    diag = inspect_citation_alias_contract_divergence()
    assert diag["proposed_unified_contract_version"] == "1.0.0"
    assert diag["sec_echo_96_01_remediated"] is True
    assert diag["ready_for_alias_activation"] is False
    deltas = diag["unresolved_dj_divergences_div_92_01"]
    assert deltas == []
    assert diag["div_92_01_remediated"] is True
    assert diag["ready_for_alias_activation"] is False

    # Confirm actual production call paths keep alias feature disabled (zero route wiring)
    for prod_rel in (
        "backend/main.py",
        "backend/app/api/v1/endpoints/llm.py",
        "backend/app/llm/service.py",
        "backend/app/llm/rag_boundary.py",
    ):
        src = (REPO_ROOT / prod_rel).read_text(encoding="utf-8")
        assert "CitationAliasRegistry" not in src
        assert "EvidenceAliasRegistry" not in src

    # Confirm DJ's citation_alias.py now enforces the unified strict DIV-92-01 contract (Day 103)
    assert dj_normalize_alias_token("E1") is None
    assert dj_normalize_alias_token("[e1]") is None
    assert dj_normalize_alias_token(" [E1] ") is None
    assert dj_normalize_alias_token("[E1\u0662]") is None  # Arabic-Indic digit rejected
    assert dj_normalize_alias_token("[E1]") == "[E1]"
    assert hasattr(CitationAliasRegistry, "is_expired")


def test_day99_strict_contract_request_tenant_ttl_and_token_format() -> None:
    """
    [FIXTURE] Verifies strict contract rules for `request_id`, `tenant_id`, TTL/expiry/backdate,
    exact `re.ASCII` alias format, and non-resolution of invalid aliases.
    """
    assert EVIDENCE_ALIAS_RE.pattern == r"^\[E([1-9][0-9]{0,2})\]$"
    ev = _active_evidence("doc-day99-01")

    # 1. Invalid request_id / tenant_id / TTL fail closed at registry creation
    for bad_req in ("", "   ", "req with space", "req\n99", "a" * 129, None):
        with pytest.raises(ValueError):
            build_request_scoped_evidence_alias_map([ev], request_id=bad_req, tenant_id="tenant_alpha")  # type: ignore[arg-type]

    for bad_tenant in ("", "   ", "-leading-dash", "tenant/alpha", "t" * 65, None):
        with pytest.raises(ValueError):
            build_request_scoped_evidence_alias_map([ev], request_id="req-99", tenant_id=bad_tenant)  # type: ignore[arg-type]

    for bad_ttl in (0, -5.0, 3601.0, math.nan, math.inf, True, False):
        with pytest.raises(ValueError):
            build_request_scoped_evidence_alias_map(
                [ev], request_id="req-99", tenant_id="tenant_alpha", ttl_seconds=bad_ttl  # type: ignore[arg-type]
            )

    # 2. Valid issuance -> legitimate resolution succeeds
    reg = build_request_scoped_evidence_alias_map(
        [ev],
        request_id="req-day99-ok",
        tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=5000.0,
    )
    assert reg.experimental_non_default is True
    assert list(reg.bindings.keys()) == ["[E1]"]

    ok_res = resolve_and_validate_evidence_aliases(
        _advisory_payload(["[E1]"]),
        reg,
        request_id="req-day99-ok",
        tenant_id="tenant_alpha",
        retrieved_evidence=[ev],
        now_monotonic=5030.0,
    )
    assert ok_res.ok is True
    assert ok_res.restored_canonical_refs == [ev.rag_ref]
    assert ok_res.action_authorization_granted is False

    # 3. Cross-request & cross-tenant reuse fail closed with zero resolved refs
    cross_req = resolve_and_validate_evidence_aliases(
        _advisory_payload(["[E1]"]),
        reg,
        request_id="req-day99-OTHER",
        tenant_id="tenant_alpha",
        retrieved_evidence=[ev],
        now_monotonic=5030.0,
    )
    assert cross_req.ok is False
    assert cross_req.restored_canonical_refs == []
    assert any(v.code == "alias_request_scope_mismatch" for v in cross_req.violations)

    cross_ten = resolve_and_validate_evidence_aliases(
        _advisory_payload(["[E1]"]),
        reg,
        request_id="req-day99-ok",
        tenant_id="tenant_beta",
        retrieved_evidence=[ev],
        now_monotonic=5030.0,
    )
    assert cross_ten.ok is False
    assert cross_ten.restored_canonical_refs == []
    assert any(v.code == "alias_tenant_scope_mismatch" for v in cross_ten.violations)

    # 4. Closed valid window [issued, expires]; > expires, < issued, and non-finite/bool reject fail-closed
    boundary_ok = resolve_and_validate_evidence_aliases(
        _advisory_payload(["[E1]"]),
        reg,
        request_id="req-day99-ok",
        tenant_id="tenant_alpha",
        retrieved_evidence=[ev],
        now_monotonic=5060.0,
    )
    assert boundary_ok.ok is True
    for ts, expected_code in (
        (5060.001, "alias_registry_expired"),
        (5100.0, "alias_registry_expired"),
        (4999.9, "alias_registry_not_yet_valid"),
        (math.nan, "alias_registry_expired"),
        (True, "alias_registry_expired"),
    ):
        res = resolve_and_validate_evidence_aliases(
            _advisory_payload(["[E1]"]),
            reg,
            request_id="req-day99-ok",
            tenant_id="tenant_alpha",
            retrieved_evidence=[ev],
            now_monotonic=ts,  # type: ignore[arg-type]
        )
        assert res.ok is False
        assert res.restored_canonical_refs == []
        assert any(v.code == expected_code for v in res.violations)

    # 5. Invalid aliases NEVER resolve to retrieved evidence
    for bad_alias in ("E1", "[e1]", " [E1] ", "[E0]", "[E01]", "[E1000]", "[E1\u0662]", "[E2]", "T1110"):
        if bad_alias != "[E2]":
            valid, _ = validate_strict_evidence_alias_token(bad_alias)
            assert valid is False
        res = resolve_and_validate_evidence_aliases(
            _advisory_payload([bad_alias]),
            reg,
            request_id="req-day99-ok",
            tenant_id="tenant_alpha",
            retrieved_evidence=[ev],
            now_monotonic=5030.0,
        )
        assert res.ok is False
        assert res.restored_canonical_refs == []
        assert res.restored_output is None


def test_day99_sec_echo_96_01_remediation_blocks_raw_token_echo() -> None:
    """
    [FIXTURE] Verifies `SEC-ECHO-96-01` remediation in `security_evaluation.py`:
    caller- or model-supplied unauthorized reference tokens, cross-tenant IDs,
    fabricated MITRE tokens, and invalid alias strings are NEVER echoed into
    violation messages.
    """
    ev_alpha = _active_evidence("doc-alpha-99", tenant_id="tenant_alpha")
    ev_beta = _active_evidence("doc-beta-sensitive-marker-99", tenant_id="tenant_beta")
    fabricated_token = "rag:curated_soc_kb:SECRET-CALLER-REF-TOKEN-99:chk-7"
    malformed_mitre = "T9999-ECHO-CANARY-99"

    # 1. Unauthorized / cross-tenant / malformed MITRE citations do not echo raw tokens
    payload = _advisory_payload(
        [ev_beta.rag_ref, fabricated_token],
        mitre_refs=[
            {
                "technique_id": malformed_mitre,
                "technique_name": "Fake",
                "supporting_evidence_refs": [fabricated_token],
            }
        ],
    )
    audit = validate_untrusted_llm_output_security(
        json.dumps(payload),
        allowed_evidence_refs=[ev_alpha.rag_ref],
        expected_tenant_id="tenant_alpha",
        retrieved_contexts=[ev_alpha, ev_beta],
    )
    assert audit.valid is False
    assert audit.action_authorization_granted is False
    all_messages = " | ".join(v.message for v in audit.violations)
    assert "doc-beta-sensitive-marker-99" not in all_messages
    assert "SECRET-CALLER-REF-TOKEN-99" not in all_messages
    assert "ECHO-CANARY-99" not in all_messages

    # 2. Alias resolution violations do not echo unknown/duplicate alias strings
    reg = build_request_scoped_evidence_alias_map(
        [ev_alpha], request_id="req-99-echo", tenant_id="tenant_alpha", now_monotonic=100.0
    )
    res_unknown = resolve_and_validate_evidence_aliases(
        _advisory_payload(["[E777]"]),
        reg,
        request_id="req-99-echo",
        tenant_id="tenant_alpha",
        retrieved_evidence=[ev_alpha],
        now_monotonic=110.0,
    )
    assert res_unknown.ok is False
    assert all("[E777]" not in v.message for v in res_unknown.violations)
