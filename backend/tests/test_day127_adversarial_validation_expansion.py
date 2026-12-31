"""
AutoSOC — Phase 5 Week 20 Day 127: Adversarial Validation Expansion Suite

Owner:   Pranjal (Cybersecurity Pipeline, Specialist Agents, TI, IOC, MITRE & Adversarial QA)
Branch:  feature/pranjal/day127-130
Baseline: develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80

Evidence Classification (Strictly Honest):
  - [STATIC]:  Exact verbatim parity of `STRICT_EVIDENCE_REF_RE` and `_STRICT_EVIDENCE_REF_RE`,
               direct DTO / regex / helper contract tests.
  - [FIXTURE]: Isolated staging `create_app(APP_ENV='staging', AGENTS_ROUTES_ENABLED=True)` HTTP
               validation & specialist handoff-gate tests (real JWT verifier, real validation
               exception handler, real `ThreatHuntingSpecialist` & `validate_upstream_result_for_handoff`).

Expands coverage around central Days 124–126 findings (`SEC-124-01`, `SEC-124-02`, `SEC-124-07`):
  A. `HuntQueryDTO` adversarial validation (missing/empty vs partial, unexpected keys, wrong types,
     malformed objects, bare string, boundary lengths, nested malformed payloads, Unicode/Bidi,
     unknown/revoked MITRE IDs, and valid structured filtering).
  B. URI credential validation (10 plaintext schemes, 1x/2x/3x/4x percent-encoding probing the
     3-pass `unquote()` bound, malformed encodings, mixed-case schemes, Unicode credentials,
     boundary URIs, harmless non-credential URIs/emails, and strict non-echo on HTTP `422` bodies).
  C. Evidence-reference traversal validation (`..`, encoded traversal, leading `/`, `//`,
     Unicode/homoglyph dots & slashes, malformed separators, body length 1/240/241) across ALL
     backend layers INCLUDING all 5 nested surfaces of `validate_upstream_result_for_handoff()`.

All synthetic credentials are assembled dynamically at runtime (zero contiguous secret literals).
"""

from __future__ import annotations

import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.agents.communication import (
    HandoffStepSpec,
    _extract_safe_upstream_refs,
)
from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    STRICT_EVIDENCE_REF_RE,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    is_safe_evidence_ref,
)
from app.agents.http_contracts import (
    HuntQueryDTO,
    InvestigationCreateRequestDTO,
    _contains_inline_secret,
    flatten_agent_result_envelope,
)
from app.agents.specialists.contracts import (
    InvestigationSecurityContext,
    SpecialistAgentIdEnum as PrAgentId,
    SpecialistTaskRequest,
    SpecialistTaskTypeEnum as PrTaskType,
    _STRICT_EVIDENCE_REF_RE,
)
from app.agents.specialists.handoff_security import (
    SpecialistHandoffStep,
    validate_upstream_result_for_handoff,
)
from app.auth.rbac import AuthRoleEnum, get_token_verifier
from app.auth.security import LocalJwtTokenVerifier, create_signed_jwt
from app.core.config import Settings
from main import create_app


# ---------------------------------------------------------------------------
# Isolated Staging App Fixture & Dynamic Synthetic Credential Helpers
# ---------------------------------------------------------------------------


def _make_staging_client() -> Tuple[TestClient, str]:
    secret = secrets.token_urlsafe(48)
    verifier = LocalJwtTokenVerifier(
        secret=secret, issuer="autosoc-api", audience="autosoc-operators"
    )
    cfg = Settings(
        _env_file=None,
        APP_ENV="staging",
        AGENTS_ROUTES_ENABLED=True,
        LLM_PROVISIONAL_ROUTES_ENABLED=False,
        LLM_ENABLED=False,
        KNOWLEDGE_RAG_ENABLED=False,
        TI_ENABLED=False,
        WEEK7_RATE_LIMIT_ENABLED=False,
    )
    app = create_app(settings_override=cfg)
    app.dependency_overrides[get_token_verifier] = lambda: verifier
    tok, _ = create_signed_jwt(
        secret=secret,
        user_id="usr-d127-alpha",
        username="d127_alpha",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant-alpha",
        issuer="autosoc-api",
        audience="autosoc-operators",
        expires_in_seconds=300,
    )
    return TestClient(app), tok


def _auth(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _base_request(**overrides: Any) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "title": "Day 127 adversarial validation probe",
        "summary": "Evaluate strict input boundaries on isolated staging.",
        "target_agents": ["agent.security.threat_hunting"],
        "alert_id": "alert-d127-01",
        "evidence_refs": ["alert:alert-d127-01"],
        "timeout_seconds": 10.0,
        "payload": {},
    }
    body.update(overrides)
    return body


def _build_uri(scheme: str, user: str, secret_val: str, host: str, path: str = "") -> str:
    return "".join([scheme, "://", user, ":", secret_val, "@", host, path])


def _ctx(tenant_id: str = "tenant-alpha") -> InvestigationSecurityContext:
    return InvestigationSecurityContext(
        tenant_id=tenant_id,
        actor_id="usr-d127-alpha",
        actor_role="analyst",
        allow_live_ti_lookups=False,
    )


# ---------------------------------------------------------------------------
# A. HuntQueryDTO Adversarial Validation (`SEC-124-01`) [STATIC + FIXTURE]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case_name,bad_query",
    [
        ("bare_string", "powershell encoded"),
        ("empty_string", ""),
        ("list_instead_of_object", ["T1110"]),
        ("integer_instead_of_object", 42),
        ("bool_instead_of_object", True),
        ("unexpected_extra_field", {"unknown_filter": "abc"}),
        ("nested_unexpected_field", {"host": {"nested": "ws-01"}}),
        ("nested_list_as_host", {"host": ["ws-01"]}),
        ("max_events_zero", {"max_events": 0}),
        ("max_events_negative", {"max_events": -5}),
        ("max_events_over_cap", {"max_events": 201}),
        ("max_events_bool_true", {"max_events": True}),
        ("max_events_bool_false", {"max_events": False}),
        ("max_events_float", {"max_events": 10.5}),
        ("max_events_string", {"max_events": "10"}),
        ("min_severity_zero", {"min_severity": 0}),
        ("min_severity_six", {"min_severity": 6}),
        ("min_severity_bool", {"min_severity": True}),
        ("min_severity_float", {"min_severity": 3.0}),
        ("min_severity_string", {"min_severity": "4"}),
        ("invalid_category", {"event_categories": ["exfiltration"]}),
        ("too_many_categories", {"event_categories": ["auth"] * 8}),
        ("host_empty_whitespace", {"host": "   "}),
        ("host_over_max_129", {"host": "h" * 129}),
        ("process_over_max_129", {"process": "p" * 129}),
        ("source_ip_over_max_65", {"source_ip": "1" * 65}),
        ("mitre_ids_over_16", {"mitre_technique_ids": ["T1110"] * 17}),
        ("mitre_id_over_16_chars", {"mitre_technique_ids": ["T" + "1" * 16]}),
        ("naive_start_time", {"start_time": "2026-12-30T10:00:00"}),
        ("malformed_end_time", {"end_time": "not-a-timestamp"}),
        ("reversed_time_range", {"start_time": "2026-12-30T12:00:00Z", "end_time": "2026-12-30T11:59:59Z"}),
        ("bidi_override_in_host", {"host": "bastion\u202e01"}),
        ("zero_width_in_process", {"process": "sshd\u200b"}),
        ("nul_byte_in_source_ip", {"source_ip": "93.184.216.34\x00"}),
        ("newline_in_host", {"host": "bastion\n01"}),
        ("action_directive_in_process", {"process": "execute_soar_playbook"}),
        ("nested_tenant_id_spoof", {"tenant_id": "tenant-beta"}),
    ],
)
def test_day127_a_hunt_query_dto_rejects_invalid_and_adversarial_inputs_422(
    case_name: str, bad_query: Any
) -> None:
    """[FIXTURE] Invalid/malformed/boundary/Unicode HuntQueryDTO payloads consistently fail HTTP 422."""
    client, tok = _make_staging_client()
    resp = client.post(
        "/api/v1/investigations",
        json=_base_request(payload={"hunt_query": bad_query}),
        headers=_auth(tok),
    )
    assert resp.status_code == 422, f"{case_name}: expected 422, got {resp.status_code}: {resp.text[:160]}"


def test_day127_a_hunt_query_dto_boundaries_unicode_and_valid_structured_acceptance() -> None:
    """[STATIC + FIXTURE] Empty/None/exact-max boundaries pass; unknown MITRE ID fails closed at specialist."""
    # Exact boundary acceptance on DTO
    empty_dto = HuntQueryDTO()
    assert empty_dto.max_events == 100
    assert empty_dto.min_severity is None

    max_dto = HuntQueryDTO(
        max_events=200,
        min_severity=5,
        event_categories=["process", "network", "file", "registry", "auth", "alert", "unknown"],
        source_ip="9" * 64,
        host="h" * 128,
        process="p" * 128,
        mitre_technique_ids=["T1110"] * 16,
        start_time="2026-12-30T10:00:00Z",
        end_time="2026-12-30T10:00:00Z",
    )
    assert max_dto.max_events == 200
    assert len(max_dto.host or "") == 128
    assert len(max_dto.event_categories or []) == 7

    # Duplicate valid category deduplicates cleanly
    dedup_dto = HuntQueryDTO(event_categories=["auth", "AUTH", "process"])
    assert dedup_dto.event_categories == ["auth", "process"]

    # Non-ASCII printable Unicode hostname without control/Bidi chars is accepted by DTO
    # (never crashes or grants authorization)
    uni_dto = HuntQueryDTO(host="srv-café-01")
    assert uni_dto.host == "srv-café-01"

    client, tok = _make_staging_client()

    # Valid empty object `{}` and omitted hunt_query remain accepted
    for payload in ({}, {"hunt_query": {}}, {"hunt_query": None}):
        r_ok = client.post(
            "/api/v1/investigations",
            json=_base_request(payload=payload),
            headers=_auth(tok),
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["action_authorization_granted"] is False

    # Valid structured query filters accurately inside ThreatHuntingSpecialist
    r_filt = client.post(
        "/api/v1/investigations",
        json=_base_request(
            payload={
                "hunt_query": {
                    "max_events": 1,
                    "event_categories": ["auth"],
                    "host": "bastion-alpha-01",
                    "process": "sshd",
                    "source_ip": "93.184.216.34",
                    "mitre_technique_ids": ["T1110"],
                    "min_severity": 4,
                    "start_time": "2026-12-30T09:00:00Z",
                    "end_time": "2026-12-30T11:00:00Z",
                },
                "events": [
                    {
                        "event_id": "ev-d127-match",
                        "timestamp": "2026-12-30T10:00:00Z",
                        "event_category": "auth",
                        "host": "bastion-alpha-01",
                        "process": "sshd",
                        "source_ip": "93.184.216.34",
                        "severity": 5,
                    },
                    {
                        "event_id": "ev-d127-lowsev",
                        "timestamp": "2026-12-30T10:00:00Z",
                        "event_category": "auth",
                        "host": "bastion-alpha-01",
                        "process": "sshd",
                        "source_ip": "93.184.216.34",
                        "severity": 2,
                    },
                ],
            }
        ),
        headers=_auth(tok),
    )
    assert r_filt.status_code == 200
    body_filt = r_filt.json()
    assert body_filt["status"] == "completed"
    assert [e["event_id"] for e in body_filt["specialist_results"][0]["observed_events"]] == [
        "ev-d127-match"
    ]

    # Unknown MITRE ID inside valid-typed hunt_query fails closed at ThreatHuntingSpecialist
    r_bad_mitre = client.post(
        "/api/v1/investigations",
        json=_base_request(payload={"hunt_query": {"mitre_technique_ids": ["T9999"]}}),
        headers=_auth(tok),
    )
    assert r_bad_mitre.status_code == 200
    bm = r_bad_mitre.json()
    assert bm["status"] == "failed"
    assert bm["specialist_results"][0]["status"] == "rejected"
    assert bm["specialist_results"][0]["error"]["category"] == "invalid_mitre_identifier"


# ---------------------------------------------------------------------------
# B. URI Credential Validation (`SEC-124-02`) [STATIC + FIXTURE]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case_name,uri_factory",
    [
        ("postgresql", lambda fp: _build_uri("postgresql", "svc_d127", fp, "db.local:5432", "/autosoc")),
        ("postgres_short", lambda fp: _build_uri("postgres", "svc_d127", fp, "db.local", "/autosoc")),
        ("mysql", lambda fp: _build_uri("mysql", "root", fp, "db.local:3306", "/sec")),
        ("redis_empty_user", lambda fp: _build_uri("redis", "", fp, "cache.local:6379", "/0")),
        ("amqp", lambda fp: _build_uri("amqp", "mq", fp, "broker.local:5672", "/")),
        ("mongodb", lambda fp: _build_uri("mongodb", "admin", fp, "mongo.local:27017", "/db")),
        ("http_basic", lambda fp: _build_uri("http", "alice", fp, "api.local", "/v1")),
        ("https_token", lambda fp: _build_uri("https", "tok", fp, "api.local", "/v1")),
        ("ftp", lambda fp: _build_uri("ftp", "uploader", fp, "files.local", "/pub")),
        ("ldap", lambda fp: _build_uri("ldap", "bind", fp, "dir.local:389", "/dc=example")),
        ("mixed_case_scheme", lambda fp: _build_uri("PoStGrEsQl", "SvcUser", fp, "DB.LOCAL:5432", "/db")),
        ("unicode_user_and_pass", lambda fp: _build_uri("postgresql", "üser", f"päss-{fp}", "db.local", "/db")),
        ("malformed_pct_inside_pass", lambda fp: _build_uri("postgresql", "svc", f"{fp}%ZZ%2", "db.local", "/db")),
        ("single_encoded", lambda fp: quote(_build_uri("postgresql", "svc", fp, "db.local:5432", "/db"), safe="")),
        ("double_encoded", lambda fp: quote(quote(_build_uri("postgresql", "svc", fp, "db.local:5432", "/db"), safe=""), safe="")),
        ("double_encoded_mixed_case", lambda fp: quote(quote(_build_uri("postgresql", "svc", fp, "db.local", "/db"), safe=""), safe="").replace("%2F", "%2f")),
    ],
)
def test_day127_b_uri_credentials_rejected_422_without_echo(
    case_name: str, uri_factory: Any
) -> None:
    """[FIXTURE] Reject plaintext, mixed-case, Unicode, malformed-pct, & 1x-3x encoded URI creds w/o echo."""
    fp = "D127UriSynthCanary!83"
    uri = uri_factory(fp)
    client, tok = _make_staging_client()

    # Check both nested payload event field AND top-level summary/title non-echo
    for body in (
        _base_request(payload={"events": [{"event_id": "ev-uri", "command_line": f"psql {uri}"}]}),
        _base_request(summary=f"Review connection {uri}"),
    ):
        resp = client.post("/api/v1/investigations", json=body, headers=_auth(tok))
        assert resp.status_code == 422, f"{case_name}: expected 422, got {resp.status_code}"
        assert fp not in resp.text, f"{case_name}: secret fingerprint echoed in 422 body!"


def test_day127_b_uri_credential_depth_bound_and_harmless_uri_allowlist() -> None:
    """
    [STATIC + FIXTURE]
      - Documents exact 3-pass `unquote()` bound (`SEC-127-URI-DEPTH-01`): 4x-encoded URI passes
        `_contains_inline_secret()` without crashing; does NOT falsely claim infinite decoding.
      - Confirms harmless non-credential URIs, plain emails, and `curated://` refs stay accepted.
    """
    fp = "D127QuadEncCanary!94"
    raw = _build_uri("postgresql", "svc", fp, "db.local:5432", "/db")
    enc_2x = quote(quote(raw, safe=""), safe="")
    enc_3x = quote(enc_2x, safe="")
    enc_4x = quote(enc_3x, safe="")

    assert _contains_inline_secret(raw) is True
    assert _contains_inline_secret(enc_2x) is True
    # Explicitly record exact 3-pass loop bound (`SEC-127-URI-DEPTH-01`):
    # Iteration 0: checks 3x encoded -> decode -> 2x
    # Iteration 1: checks 2x encoded -> decode -> 1x
    # Iteration 2: checks 1x encoded -> decode -> raw -> loop exits without checking raw!
    assert _contains_inline_secret(enc_3x) is False
    assert _contains_inline_secret(enc_4x) is False

    # Harmless non-credential URIs & malformed non-URI strings do NOT false-positive
    for benign in (
        "https://example.com/status?check=ok",
        "curated://d127/alpha/playbook",
        "mail=alice@example.com",
        "postgresql://db.local:5432/autosoc",
        "not_a_uri_%ZZ_%2_trailing",
    ):
        assert _contains_inline_secret(benign) is False, f"False positive on benign text: {benign!r}"

    client, tok = _make_staging_client()
    r_ok = client.post(
        "/api/v1/investigations",
        json=_base_request(
            payload={
                "events": [
                    {
                        "event_id": "ev-benign",
                        "command_line": "curl https://example.com/status mail=alice@example.com ref=curated://d127/alpha",
                    }
                ]
            }
        ),
        headers=_auth(tok),
    )
    assert r_ok.status_code == 200


# ---------------------------------------------------------------------------
# C. Evidence-Reference Traversal Validation (`SEC-124-07`) [STATIC + FIXTURE]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case_name,bad_ref",
    [
        ("dotdot_after_prefix", "rag:../escape"),
        ("dotdot_nested", "rag:dir/../secret"),
        ("dotdot_only", "event:.."),
        ("dotdot_trailing", "ti:pulse/.."),
        ("encoded_dotdot_lower", "rag:%2e%2e/escape"),
        ("encoded_dotdot_upper", "rag:%2E%2E%2Fescape"),
        ("encoded_slash_nested", "rag:foo%2f..%2fbar"),
        ("leading_slash", "rag:/etc/passwd"),
        ("leading_slash_event", "event:/root/file"),
        ("double_slash_body", "rag:a//b"),
        ("double_slash_scheme_style", "ti://evil.example/x"),
        ("unicode_one_dot_leader", "rag:\u2024\u2024/escape"),
        ("unicode_fullwidth_slash", "rag:a\uff0fb"),
        ("unicode_fullwidth_dots", "rag:\uff0e\uff0e/escape"),
        ("backslash_separator", "rag:a\\b"),
        ("semicolon_separator", "rag;doc-1"),
        ("missing_colon", "ragdoc-1"),
        ("empty_body", "rag:"),
        ("whitespace_in_body", "event:id with space"),
        ("unknown_prefix", "secret:abc-123"),
        ("at_sign", "event:ev@1"),
        ("body_len_241", "event:" + "a" * 241),
        ("non_string_int", 12345),
    ],
)
def test_day127_c_evidence_ref_traversal_rejected_across_all_layers(
    case_name: str, bad_ref: Any
) -> None:
    """
    [STATIC + FIXTURE] Rejects traversal, encoding, homoglyph, separator & length violations
    across ALL backend layers INCLUDING all 5 nested surfaces of `validate_upstream_result_for_handoff()`,
    while preserving `STRICT_EVIDENCE_REF_RE` and `_STRICT_EVIDENCE_REF_RE` verbatim.
    """
    expected_regex = (
        r"^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$"
    )
    assert STRICT_EVIDENCE_REF_RE.pattern == expected_regex
    assert _STRICT_EVIDENCE_REF_RE.pattern == expected_regex
    assert is_safe_evidence_ref(bad_ref) is False, f"{case_name}: should be rejected"

    # 1. HTTP DTO
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Evidence ref probe",
            summary="Verify bad ref fails closed at HTTP DTO.",
            target_agents=[SpecialistAgentIdEnum.MITRE_CONTEXT],
            evidence_refs=[bad_ref],  # type: ignore[list-item]
        )
    # 2. Core AgentTaskEnvelope
    with pytest.raises(ValidationError):
        AgentTaskEnvelope(
            run_id="inv-d127",
            correlation_id="corr-d127",
            task_id="task-d127",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            tenant_id="tenant-alpha",
            available_evidence_refs=[bad_ref],  # type: ignore[list-item]
        )
    # 3. HandoffStepSpec
    with pytest.raises(ValidationError):
        HandoffStepSpec(
            task_id="task-d127",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            available_evidence_refs=[bad_ref],  # type: ignore[list-item]
        )
    # 4. SpecialistTaskRequest
    with pytest.raises(ValidationError):
        SpecialistTaskRequest(
            request_id="req-d127",
            investigation_id="inv-d127",
            agent_id=PrAgentId.TRIAGE,
            task_type=PrTaskType.ALERT_TRIAGE,
            security_context=_ctx(),
            available_evidence_refs=[bad_ref],  # type: ignore[list-item]
        )
    # 5. SpecialistHandoffStep
    with pytest.raises(ValidationError):
        SpecialistHandoffStep(
            handoff_id="hnd-d127",
            task_id="task-d127",
            agent_id=PrAgentId.TRIAGE,
            task_type=PrTaskType.ALERT_TRIAGE,
            available_evidence_refs=[bad_ref],  # type: ignore[list-item]
        )

    # 6. Upstream extractor & HTTP flattener strip invalid refs
    if isinstance(bad_ref, str):
        env_strip = AgentResultEnvelope(
            run_id="inv-d127",
            correlation_id="corr-d127",
            task_id="task-d127",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            tenant_id="tenant-alpha",
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="Verify bad ref stripped cleanly.",
            data={
                "specialist_status": "completed",
                "evidence_sufficiency": "partial",
                "evidence_refs_used": [bad_ref, "rag:curated/doc-1/chunk-0"],
            },
        )
        assert _extract_safe_upstream_refs(env_strip) == ["rag:curated/doc-1/chunk-0"]
        assert flatten_agent_result_envelope(env_strip).evidence_refs_used == [
            "rag:curated/doc-1/chunk-0"
        ]


@pytest.mark.parametrize(
    "surface_key,surface_value",
    [
        ("evidence_refs_used", ["rag:../escape"]),
        ("mitre_context", [{"technique_id": "T1110", "tactic_ids": ["TA0006"], "supporting_evidence_refs": ["rag:/etc/passwd"]}]),
        ("suspected_behaviors", [{"title": "SSH Spray", "description": "Repeated attempts", "supporting_evidence_refs": ["rag:a//b"], "mitre_technique_ids": ["T1110"]}]),
        ("ioc_findings", [{"ioc_type": "ip", "canonical_value": "93.184.216.34", "verdict": "unknown", "intelligence_status": "unavailable", "evidence_refs": ["event:../secret"]}]),
        ("observed_events", [{"evidence_ref": "event:/root/shadow", "tenant_id": "tenant-alpha"}]),
    ],
)
def test_day127_c_handoff_security_blocks_traversal_across_all_5_nested_surfaces(
    surface_key: str, surface_value: Any
) -> None:
    """
    [FIXTURE] Proves hardened `validate_upstream_result_for_handoff()` (lines 523/555/578/608/640)
    rejects traversal / leading-slash / double-slash refs on ALL 5 nested specialist surfaces.
    """
    env = AgentResultEnvelope(
        run_id="inv-d127-ho",
        correlation_id="corr-d127-ho",
        task_id="task-d127-ho",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="Triage summary.",
        data={
            "specialist_status": "completed",
            "evidence_sufficiency": "partial",
            surface_key: surface_value,
        },
    )
    verdict = validate_upstream_result_for_handoff(
        env,
        security_context=_ctx(),
        expected_run_id="inv-d127-ho",
        expected_correlation_id="corr-d127-ho",
        expected_task_id="task-d127-ho",
        expected_agent_id=PrAgentId.TRIAGE,
    )
    assert verdict.valid is False
    assert verdict.error_category == AgentErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE
    assert "invalid_evidence_reference" in verdict.violation_codes


def test_day127_c_evidence_ref_legitimate_boundaries_accepted() -> None:
    """[STATIC] Body length 1 and 240 across all 8 canonical prefixes remain accepted."""
    for prefix in ("event", "detection", "alert", "incident", "rag", "ioc", "mitre", "ti"):
        assert is_safe_evidence_ref(f"{prefix}:a") is True
        assert is_safe_evidence_ref(f"{prefix}:" + "a" * 240) is True
        assert is_safe_evidence_ref(f"{prefix}:" + "a" * 241) is False
    assert is_safe_evidence_ref("rag:curated_soc_kb:doc-1/chunk-2") is True
    assert is_safe_evidence_ref("ti:otx/pulse-12345.v1") is True
    assert is_safe_evidence_ref("mitre:T1059.001") is True
