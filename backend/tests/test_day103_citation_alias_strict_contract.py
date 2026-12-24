"""
AutoSOC — DJ Day 103 Strict Citation Alias Contract Tests (`DIV-92-01` & `SEC-ECHO-96-01`).

Covers all five `DIV-92-01` requirements plus zero raw-token reflection inside
`backend/app/llm/citation_alias.py` while keeping `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`.
"""

from __future__ import annotations

import json
import math
import pytest

from app.knowledge.contracts import KnowledgeDomainEnum
from app.llm.boundary import PromptInjectionScanResult
from app.llm.citation_alias import (
    CitationAliasError,
    CitationAliasRegistry,
    EXPERIMENTAL_CITATION_ALIAS_ENABLED,
    _normalize_alias_token,
    resolve_and_validate_aliased_security_output,
)
from app.llm.rag_boundary import LLMRagContextBundle, LLMRagContextChunk, RAGRetrievalStatusEnum
from app.llm.security_evaluation import RetrievedContextEvidence


def _chunk(
    doc_id: str,
    *,
    tenant_id: str = "tenant_alpha",
    is_expired: object = False,
    revoked: object = False,
    is_untrusted_data: object = False,
    is_operational_eligible: object = True,
) -> LLMRagContextChunk:
    return LLMRagContextChunk(
        evidence_ref_id=f"rag:curated_soc_kb:{doc_id}:c0",
        chunk_id="c0",
        document_id=doc_id,
        source_id="curated_soc_kb",
        title=f"Playbook {doc_id}",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id=tenant_id,
        chunk_index=0,
        total_chunks=1,
        score=0.9,
        text="Review SSH authentication logs on bastion-01.",
        mitre_tactics=["TA0006"],
        mitre_techniques=["T1110.001"],
        ioc_refs=[],
        collected_at="2026-12-23T00:00:00Z",
        is_expired=is_expired,  # type: ignore[arg-type]
        revoked=revoked,  # type: ignore[arg-type]
        is_untrusted_data=is_untrusted_data,  # type: ignore[arg-type]
        is_operational_eligible=is_operational_eligible,  # type: ignore[arg-type]
        injection_scan=PromptInjectionScanResult(),
    )


def _bundle(chunks: list[LLMRagContextChunk], tenant_id: str = "tenant_alpha") -> LLMRagContextBundle:
    return LLMRagContextBundle(
        status=RAGRetrievalStatusEnum.SUCCESS,
        tenant_id=tenant_id,
        chunks=chunks,
        allowed_evidence_refs=[c.evidence_ref_id for c in chunks],
    )


def _ev(doc_id: str, tenant_id: str = "tenant_alpha") -> RetrievedContextEvidence:
    return RetrievedContextEvidence(
        source_id="curated_soc_kb",
        document_id=doc_id,
        chunk_id="c0",
        tenant_id=tenant_id,
        domain="threat_playbook",
        content_excerpt="Review SSH authentication logs on bastion-01.",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )


def _valid_payload(refs: list[str]) -> str:
    return json.dumps(
        {
            "schema_version": "1.0.0",
            "claim_origin": "llm_advisory",
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Repeated SSH authentication failures require manual review.",
            "evidence_refs": refs,
            "confidence": 0.72,
            "mitre_references": [
                {
                    "technique_id": "T1110.001",
                    "technique_name": "Password Guessing",
                    "supporting_evidence_refs": refs[:1],
                }
            ],
        }
    )


def test_day103_strict_alias_syntax_ascii_and_no_whitespace_strip() -> None:
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    for good in ("[E1]", "[E9]", "[E10]", "[E999]"):
        assert _normalize_alias_token(good) == good

    for bad in (
        "E1",
        "[e1]",
        "[e99]",
        " [E1]",
        "[E1] ",
        "[E1]\n",
        "\t[E1]",
        "[E0]",
        "[E01]",
        "[E1000]",
        "[[E1]]",
        "[E1",
        "E1]",
        "(E1)",
        "[E1\u0662]",
        "[E1\u0968]",
        "[\u04151]",
        "[E1\u200b]",
        "\u202e[E1]",
        "rag:curated_soc_kb:doc-1:c0",
        "",
        None,
        123,
    ):
        assert _normalize_alias_token(bad) is None, f"Accepted invalid alias: {bad!r}"


def test_day103_strict_lifecycle_all_non_false_excluded() -> None:
    # Only explicit (False, False, False, True) receives an alias
    valid_c = _chunk("doc-ok")
    ineligible_chunks = [
        _chunk("doc-exp-none", is_expired=None),
        _chunk("doc-exp-true", is_expired=True),
        _chunk("doc-rev-none", revoked=None),
        _chunk("doc-rev-true", revoked=True),
        _chunk("doc-unt-none", is_untrusted_data=None),
        _chunk("doc-unt-true", is_untrusted_data=True),
        _chunk("doc-elig-false", is_operational_eligible=False),
    ]
    reg = CitationAliasRegistry.from_rag_bundle(
        _bundle([valid_c, *ineligible_chunks]),
        request_id="req-day103-lc",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=100.0,
    )
    assert reg.allowed_aliases == ["[E1]"]
    assert reg.allowed_canonical_refs == ["rag:curated_soc_kb:doc-ok:c0"]


def test_day103_request_binding_ttl_expiry_clock_skew_and_cross_request() -> None:
    bundle = _bundle([_chunk("doc-ttl")])
    for bad_req in ("", " ", " req-1", "req-1 ", "req\n1", "a" * 129, None):
        with pytest.raises(CitationAliasError):
            CitationAliasRegistry.from_rag_bundle(
                bundle, request_id=bad_req, expected_tenant_id="tenant_alpha"  # type: ignore[arg-type]
            )

    for bad_ttl in (0, -1, 3600.1, math.nan, math.inf, -math.inf, True, False):
        with pytest.raises(CitationAliasError):
            CitationAliasRegistry.from_rag_bundle(
                bundle, request_id="req-103-ttl", expected_tenant_id="tenant_alpha", ttl_seconds=bad_ttl  # type: ignore[arg-type]
            )

    for bad_clock in (math.nan, math.inf, True, False):
        with pytest.raises(CitationAliasError):
            CitationAliasRegistry.from_rag_bundle(
                bundle, request_id="req-103-ttl", expected_tenant_id="tenant_alpha", now_monotonic=bad_clock  # type: ignore[arg-type]
            )

    reg = CitationAliasRegistry.from_rag_bundle(
        bundle,
        request_id="req-103-a",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=100.0,
    )
    assert reg.is_expired(now_monotonic=100.0) is False
    assert reg.is_expired(now_monotonic=160.0) is False
    assert reg.is_expired(now_monotonic=160.01) is True
    assert reg.is_expired(now_monotonic=99.99) is True
    assert reg.is_expired(now_monotonic=math.nan) is True
    assert reg.is_expired(now_monotonic=True) is True  # type: ignore[arg-type]

    # Positive resolution within window
    ok_res = resolve_and_validate_aliased_security_output(
        _valid_payload(["[E1]"]),
        reg,
        request_id="req-103-a",
        tenant_id="tenant_alpha",
        now_monotonic=120.0,
        retrieved_contexts=[_ev("doc-ttl")],
    )
    assert ok_res.ok is True

    # Cross-request reuse rejected
    xr_res = resolve_and_validate_aliased_security_output(
        _valid_payload(["[E1]"]),
        reg,
        request_id="req-103-b",
        tenant_id="tenant_alpha",
        now_monotonic=120.0,
        retrieved_contexts=[_ev("doc-ttl")],
    )
    assert xr_res.ok is False
    assert xr_res.validation_errors[0].issue_type == "alias_request_scope_mismatch"

    # Cross-tenant reuse rejected
    xt_res = resolve_and_validate_aliased_security_output(
        _valid_payload(["[E1]"]),
        reg,
        request_id="req-103-a",
        tenant_id="tenant_beta",
        now_monotonic=120.0,
        retrieved_contexts=[_ev("doc-ttl")],
    )
    assert xt_res.ok is False
    assert xt_res.validation_errors[0].issue_type == "alias_tenant_scope_mismatch"

    # Expired resolution rejected
    exp_res = resolve_and_validate_aliased_security_output(
        _valid_payload(["[E1]"]),
        reg,
        request_id="req-103-a",
        tenant_id="tenant_alpha",
        now_monotonic=160.1,
        retrieved_contexts=[_ev("doc-ttl")],
    )
    assert exp_res.ok is False
    assert exp_res.validation_errors[0].issue_type == "alias_registry_expired"

    # Backdated clock resolution rejected
    back_res = resolve_and_validate_aliased_security_output(
        _valid_payload(["[E1]"]),
        reg,
        request_id="req-103-a",
        tenant_id="tenant_alpha",
        now_monotonic=99.0,
        retrieved_contexts=[_ev("doc-ttl")],
    )
    assert back_res.ok is False
    assert back_res.validation_errors[0].issue_type == "alias_registry_not_yet_valid"


def test_day103_sec_echo_96_01_zero_raw_alias_or_identifier_reflection() -> None:
    bundle = _bundle([_chunk("doc-echo")])
    reg = CitationAliasRegistry.from_rag_bundle(
        bundle,
        request_id="req-103-echo",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=50.0,
    )
    raw_secrets = [
        "BETA_SECRET_ALIAS_103_CANARY",
        "rag:curated_soc_kb:doc-beta-secret-103:c9",
        "E42",
        "[E42\u0662]",
        " [E42] ",
        "".join(["sk", "-", "Day103AliasSecretCanary99"]),
    ]
    for raw_tok in raw_secrets:
        with pytest.raises(CitationAliasError) as exc_info:
            reg.resolve_alias(
                raw_tok,
                request_id="req-103-echo",
                tenant_id="tenant_alpha",
                now_monotonic=60.0,
            )
        assert raw_tok not in str(exc_info.value)

        res = resolve_and_validate_aliased_security_output(
            _valid_payload([raw_tok]),
            reg,
            request_id="req-103-echo",
            tenant_id="tenant_alpha",
            now_monotonic=60.0,
            retrieved_contexts=[_ev("doc-echo")],
        )
        assert res.ok is False
        blob = json.dumps(res.model_dump(mode="json"))
        assert raw_tok not in blob

    # Duplicate strict alias does not echo alias token
    dup_res = resolve_and_validate_aliased_security_output(
        _valid_payload(["[E1]", "[E1]"]),
        reg,
        request_id="req-103-echo",
        tenant_id="tenant_alpha",
        now_monotonic=60.0,
        retrieved_contexts=[_ev("doc-echo")],
    )
    assert dup_res.ok is False
    assert dup_res.validation_errors[0].issue_type == "duplicate_alias_citation"
    assert "[E1]" not in dup_res.validation_errors[0].message
