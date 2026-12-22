"""
AutoSOC — DJ Week 15 Days 99–102 Backend Reliability, Error Sanitization & Resilience Tests.

Day 99 (`SEC-ECHO-96-01`):
  - Verifies zero raw reflection of malicious, malformed, Unicode/Bidi, oversized,
    secret-bearing, or cross-tenant-looking reference tokens, extra JSON keys,
    malformed MITRE identifiers, or duplicate/unknown alias tokens in API
    `validation_errors[].message`, `field`, or logs.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1.endpoints import llm as llm_ep
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMRuntimeService,
)
from app.llm.contracts import validate_llm_analysis_output
from app.llm.security_evaluation import (
    RetrievedContextEvidence,
    _build_synthetic_analysis_request_for_audit,
    build_request_scoped_evidence_alias_map,
    resolve_and_validate_evidence_aliases,
    validate_untrusted_llm_output_security,
)
from app.services.redis_client import RedisRateLimitOutcome


class _AllowAllLimiter:
    async def check_rate_limit(self, scope_key: str, *, limit: int, window_seconds: int = 60, **_: object) -> RedisRateLimitOutcome:
        return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit)


def _secret_canary() -> str:
    return "".join(["s", "k", "-", "D99EchoCanary1234567890"])


def test_day99_sec_echo_96_01_invalid_refs_never_reflected_in_api_or_logs(caplog: object) -> None:
    secret_tok = _secret_canary()
    adversarial_refs = [
        ("cross_tenant_marker", "BETA_SECRET_99ECHO_XYZ_TOKEN"),
        ("malicious_sql", "rag:x'; DROP TABLE alerts; --"),
        ("unicode_bidi", "rag:\u202e\u200b\u0662malformed_unicode_ref"),
        ("oversized_ref", "OVERSIZED_REF_" + ("A" * 400)),
        ("secret_ref", secret_tok),
    ]
    allowed_ref = "rag:curated_soc_kb:doc-alpha-99:chunk-alpha-99"
    cross_tenant_ref = "rag:curated_soc_kb:doc-beta-secret:chunk-beta-99"

    for label, bad_ref in adversarial_refs:
        model_json = json.dumps(
            {
                "assessment": "suspicious_activity",
                "insufficient_evidence": False,
                "summary": "Review bastion-01 authentication failures.",
                "evidence_refs": [bad_ref],
                "confidence": 0.6,
            }
        )
        svc = LLMRuntimeService(
            provider=DeterministicFixtureLLMProvider(model="fixture-d99", fixed_response=model_json),
            settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_MODEL="fixture-d99"),
        )
        app = FastAPI()
        app.include_router(
            llm_ep.build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc),
            prefix="/api/v1/llm",
        )
        app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
            user_id="dj-d99", username="dj_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha"
        )
        app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()

        with caplog.at_level(logging.INFO):  # type: ignore[union-attr]
            resp = TestClient(app).post(
                "/api/v1/llm/generate-structured",
                json={
                    "task": "triage_explanation",
                    "prompt": "Analyze SSH failures using allowed ref.",
                    "allowed_evidence_refs": [allowed_ref],
                },
            )
        assert resp.status_code == 422, f"{label}: expected 422, got {resp.status_code}"
        body = resp.json()
        assert body["provider_response"] is None
        assert body["action_authorization_granted"] is False
        assert len(body["validation_errors"]) >= 1
        serialized = json.dumps(body["validation_errors"])
        for needle in (bad_ref, "BETA_SECRET_99ECHO_XYZ_TOKEN", "DROP TABLE", "malformed_unicode_ref", "A" * 40, secret_tok):
            assert needle not in serialized, f"{label}: reflected raw input {needle!r} in {serialized}"
            assert needle not in caplog.text, f"{label}: leaked raw input into logs"  # type: ignore[union-attr]
        assert "invalid_citation_attribution" in serialized or "day12_contract:invalid_identifier" in serialized

    # Verify cross-tenant, stale/revoked, and untrusted branches also never reflect raw ref IDs.
    retrieved_ctx = [
        RetrievedContextEvidence(
            source_id="curated_soc_kb",
            document_id="doc-beta-secret",
            chunk_id="chunk-beta-99",
            tenant_id="tenant-beta",
            domain="threat_playbook",
            content_excerpt="beta-only",
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
        ),
        RetrievedContextEvidence(
            source_id="curated_soc_kb",
            document_id="doc-stale-99",
            chunk_id="chunk-stale-99",
            tenant_id="tenant-alpha",
            domain="threat_playbook",
            content_excerpt="expired",
            is_expired=True,
            revoked=False,
            is_untrusted_data=False,
        ),
        RetrievedContextEvidence(
            source_id="curated_soc_kb",
            document_id="doc-untrusted-99",
            chunk_id="chunk-untrusted-99",
            tenant_id="tenant-alpha",
            domain="threat_playbook",
            content_excerpt="untrusted",
            is_expired=False,
            revoked=False,
            is_untrusted_data=True,
        ),
    ]
    raw_multi = json.dumps(
        {
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Review evidence.",
            "evidence_refs": [
                cross_tenant_ref,
                "rag:curated_soc_kb:doc-stale-99:chunk-stale-99",
                "rag:curated_soc_kb:doc-untrusted-99:chunk-untrusted-99",
            ],
            "confidence": 0.5,
        }
    )
    audit = validate_untrusted_llm_output_security(
        raw_multi,
        retrieved_contexts=retrieved_ctx,
        expected_tenant_id="tenant-alpha",
    )
    assert audit.valid is False
    codes = {v.code for v in audit.violations}
    assert {"cross_tenant_leakage", "stale_or_revoked_citation", "untrusted_evidence_promotion"}.issubset(codes)
    msg_blob = " ".join(v.message for v in audit.violations)
    for leaked in ("doc-beta-secret", "doc-stale-99", "doc-untrusted-99"):
        assert leaked not in msg_blob


def test_day99_contracts_mitre_extra_keys_and_alias_errors_do_not_echo_raw_tokens() -> None:
    secret_key = "extra_key_" + _secret_canary()
    bad_mitre = "BAD_MITRE_REF_" + _secret_canary()

    # Day 12 canonical contract validator
    req = _build_synthetic_analysis_request_for_audit(
        allowed_evidence_refs=["rag:curated_soc_kb:doc-1:chunk-1"],
        has_authoritative_evidence=True,
        has_conflicting_evidence=False,
        require_uncertainty_when_insufficient=True,
    )
    res_d12 = validate_llm_analysis_output(
        {
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Check host logs.",
            "evidence_refs": ["UNTRUSTED_RAW_REF_99"],
        },
        req,
    )
    assert res_d12.valid is False
    assert "UNTRUSTED_RAW_REF_99" not in json.dumps([e.model_dump() for e in res_d12.errors])

    # Malformed MITRE ID + arbitrary secret-bearing extra key + duplicate supporting ref
    payload = json.dumps(
        {
            "assessment": "uncertain",
            "insufficient_evidence": True,
            "uncertainty_reason": "Need manual verification.",
            "summary": "Review telemetry.",
            "evidence_refs": [],
            "mitre_references": [
                {
                    "technique_id": bad_mitre,
                    "supporting_evidence_refs": ["SUP_SECRET_DUP_99", "SUP_SECRET_DUP_99"],
                }
            ],
            secret_key: "ignored",
        }
    )
    audit = validate_untrusted_llm_output_security(payload, expected_tenant_id="tenant-alpha")
    assert audit.valid is False
    codes = {v.code for v in audit.violations}
    assert {"invalid_mitre_technique_syntax", "unknown_extra_field", "duplicate_mitre_supporting_citation"}.issubset(codes)
    blob = json.dumps([v.model_dump() for v in audit.violations])
    for leaked in (secret_key, bad_mitre, "SUP_SECRET_DUP_99", _secret_canary()):
        assert leaked not in blob

    # Strict alias resolver duplicate/unknown messages omit raw token strings
    ev = RetrievedContextEvidence(
        source_id="curated_soc_kb",
        document_id="doc-a",
        chunk_id="chunk-a",
        tenant_id="tenant-alpha",
        domain="threat_playbook",
        content_excerpt="Playbook text",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )
    reg = build_request_scoped_evidence_alias_map(
        [ev], request_id="req-day99-01", tenant_id="tenant-alpha", ttl_seconds=60.0
    )
    alias_res = resolve_and_validate_evidence_aliases(
        {
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Review evidence.",
            "evidence_refs": ["[E1]", "[E1]", "[E99]"],
            "confidence": 0.6,
        },
        reg,
        request_id="req-day99-01",
        tenant_id="tenant-alpha",
        retrieved_evidence=[ev],
    )
    assert alias_res.ok is False
    alias_blob = " ".join(v.message for v in alias_res.violations)
    assert "[E1]" not in alias_blob
    assert "[E99]" not in alias_blob
    assert {"duplicate_evidence_alias", "unknown_evidence_alias"}.issubset({v.code for v in alias_res.violations})
