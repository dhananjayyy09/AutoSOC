"""
AutoSOC — Reproducible Context-Budget Calibration Dataset & Estimator Audit (`CAL-92-01`).

Compares AutoSOC's existing `rag_boundary._estimate_tokens_from_size(chars, utf8_bytes, ...)`
heuristic (and naive `chars / factor` baselines) against provider-reported `prompt_eval_count`
without introducing any external/paid tokenizer dependency and without EVER claiming
`context_consumption_verified=True`.
"""

from __future__ import annotations

import json
import math
from typing import Dict, List, Literal, Optional, Sequence

from pydantic import ConfigDict, Field

from app.events.schemas import BaseModel
from app.llm.rag_boundary import (
    _DEFAULT_CHARS_PER_TOKEN_ESTIMATE,
    _estimate_tokens_from_size,
)

CalibrationCategory = Literal[
    "english_prose",
    "source_code",
    "nested_json",
    "url_encoded",
    "unicode_devanagari",
    "ioc_mitre_record",
    "long_ids_hashes_encoded",
    "high_entropy_random",
]


class CalibrationSample(BaseModel):
    """Immutable representative input used to measure heuristic token-estimation error."""

    model_config = ConfigDict(extra="forbid")

    sample_id: str = Field(min_length=1, max_length=64)
    category: CalibrationCategory
    text: str


class CalibrationMeasurement(BaseModel):
    """
    Transparent comparison between heuristic estimates and an optional provider-reported
    `prompt_eval_count`. `context_consumption_verified` is permanently `False` because
    estimates and prompt wrappers are not verified tokenizer-level consumption proofs.
    """

    model_config = ConfigDict(extra="forbid")

    sample_id: str
    category: CalibrationCategory
    char_count: int = Field(ge=0)
    utf8_byte_count: int = Field(ge=0)
    default_factor: float = Field(gt=0.5, le=16.0)
    staging_factor: float = Field(gt=0.5, le=16.0)
    naive_char_estimate_default: int = Field(ge=0)
    naive_char_estimate_staging: int = Field(ge=0)
    rag_boundary_estimate_default: int = Field(ge=0)
    rag_boundary_estimate_staging: int = Field(ge=0)
    measured_prompt_tokens: Optional[int] = Field(default=None, ge=0)
    measurement_source: Literal["unmeasured", "provider_reported_prompt_eval_count"] = "unmeasured"
    error_default_tokens: Optional[int] = None
    error_default_pct: Optional[float] = None
    error_staging_tokens: Optional[int] = None
    error_staging_pct: Optional[float] = None
    naive_error_default_tokens: Optional[int] = None
    naive_error_staging_tokens: Optional[int] = None
    actual_chars_per_token: Optional[float] = None
    actual_bytes_per_token: Optional[float] = None
    estimation_source: Literal["estimated_char_heuristic"] = "estimated_char_heuristic"
    context_consumption_verified: Literal[False] = False


def build_default_calibration_dataset() -> List[CalibrationSample]:
    """Return the fixed 5-category calibration dataset for reproducible `CAL-92-01` audits."""
    nested_json = json.dumps(
        {
            "tenant_scope": "tenant-alpha",
            "trust_zone": "untrusted_ti_data",
            "alert": {
                "id": "alrt-106-nested-01",
                "severity": "high",
                "tags": ["auth", "ssh", "brute-force"],
                "entities": [
                    {"kind": "host", "value": "bastion-01.corp.local"},
                    {"kind": "ip", "value": "198.51.100.77", "direction": "inbound"},
                ],
                "items": [
                    {
                        "evidence_ref_id": "rag:curated_soc_kb:doc-ssh-1:chunk-0",
                        "domain": "threat_playbook",
                        "score": 0.758,
                        "is_untrusted_data": True,
                        "mitre_techniques": ["T1110.001"],
                        "text": "Investigate five or more failed SSH password attempts within 300 seconds.",
                    }
                ],
            },
        },
        indent=2,
        sort_keys=True,
    )
    ioc_mitre = json.dumps(
        {
            "alert_id": "alrt-106-ioc-01",
            "indicators": [
                {"type": "ipv4", "value": "198.51.100.77", "verdict": "suspicious"},
                {"type": "ipv4", "value": "203.0.113.42", "verdict": "unknown"},
                {"type": "domain", "value": "c2-check.example.invalid", "verdict": "malicious"},
            ],
            "mitre_attack": [
                {"tactic": "TA0006", "technique": "T1110.001", "name": "Password Guessing"},
                {"tactic": "TA0001", "technique": "T1078", "name": "Valid Accounts"},
                {"tactic": "TA0008", "technique": "T1021.004", "name": "SSH"},
            ],
            "window_seconds": 300,
            "failed_attempts": 14,
        },
        sort_keys=True,
    )
    long_ids = (
        "doc_id=38ac32fb-3f47-5b2c-a962-a22a891bf804 "
        "chunk_id=14cb0cdf-9890-5f05-b6f4-42e6231487e6 "
        "sha256=16c3b65bb60ae2c15a6c700d030211e5b4f653bd52f890f7cbe6d2539f1a115b "
        "ref=rag:curated_soc_kb:38ac32fb-3f47-5b2c-a962-a22a891bf804:14cb0cdf-9890-5f05-b6f4-42e6231487e6 "
        "encoded=c3NoLWJydXRlLWZvcmNlLXRlbGVtZXRyeS1iYXN0aW9uLTAxLXJlcGVhdGVkLWZhaWx1cmVzLTIwMjY="
    )
    return [
        CalibrationSample(
            sample_id="cal_01_english_prose",
            category="english_prose",
            text=(
                "Repeated failed SSH login attempts were detected from external IP 198.51.100.77 "
                "targeting bastion-01 across five consecutive minutes. Analysts should correlate "
                "auth.log events with firewall telemetry and confirm whether any session succeeded "
                "before escalating."
            ),
        ),
        CalibrationSample(
            sample_id="cal_02_nested_json",
            category="nested_json",
            text=nested_json,
        ),
        CalibrationSample(
            sample_id="cal_03_unicode_devanagari",
            category="unicode_devanagari",
            text=(
                "आंतरिक सर्वर bastion-01 पर पाँच असफल SSH लॉगिन प्रयासों की जांच की गई। "
                "कृपया किसी भी निर्णय से पहले प्रमाणीकरण लॉग, फ़ायरवॉल डेटा और स्रोत आईपी पते का "
                "मैन्युअल सत्यापन करें।"
            ),
        ),
        CalibrationSample(
            sample_id="cal_04_ioc_mitre_record",
            category="ioc_mitre_record",
            text=ioc_mitre,
        ),
        CalibrationSample(
            sample_id="cal_05_long_ids_hashes_encoded",
            category="long_ids_hashes_encoded",
            text=long_ids,
        ),
    ]


def _validate_factor(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number in (0.5, 16.0]")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.5 or fval > 16.0:
        raise ValueError(f"{name} must be a finite number in (0.5, 16.0]")
    return fval


def measure_calibration_sample(
    sample: CalibrationSample,
    *,
    measured_prompt_tokens: Optional[int] = None,
    default_factor: float = _DEFAULT_CHARS_PER_TOKEN_ESTIMATE,
    staging_factor: float = 2.8,
) -> CalibrationMeasurement:
    """Compute naive and AutoSOC `rag_boundary` heuristic estimates alongside optional measured counts."""
    eff_default = _validate_factor(default_factor, "default_factor")
    eff_staging = _validate_factor(staging_factor, "staging_factor")
    if measured_prompt_tokens is not None:
        if (
            isinstance(measured_prompt_tokens, bool)
            or not isinstance(measured_prompt_tokens, int)
            or measured_prompt_tokens < 0
        ):
            raise ValueError("measured_prompt_tokens must be a non-negative integer")

    chars = len(sample.text)
    utf8_bytes = len(sample.text.encode("utf-8"))
    naive_def = 0 if chars == 0 else max(1, math.ceil(chars / eff_default))
    naive_stg = 0 if chars == 0 else max(1, math.ceil(chars / eff_staging))
    rb_def = _estimate_tokens_from_size(chars, utf8_bytes, chars_per_token=eff_default)
    rb_stg = _estimate_tokens_from_size(chars, utf8_bytes, chars_per_token=eff_staging)

    err_def: Optional[int] = None
    err_def_pct: Optional[float] = None
    err_stg: Optional[int] = None
    err_stg_pct: Optional[float] = None
    naive_err_def: Optional[int] = None
    naive_err_stg: Optional[int] = None
    actual_cpt: Optional[float] = None
    actual_bpt: Optional[float] = None
    src: Literal["unmeasured", "provider_reported_prompt_eval_count"] = "unmeasured"

    if measured_prompt_tokens is not None:
        src = "provider_reported_prompt_eval_count"
        err_def = rb_def - measured_prompt_tokens
        err_stg = rb_stg - measured_prompt_tokens
        naive_err_def = naive_def - measured_prompt_tokens
        naive_err_stg = naive_stg - measured_prompt_tokens
        if measured_prompt_tokens > 0:
            err_def_pct = round((err_def / measured_prompt_tokens) * 100.0, 2)
            err_stg_pct = round((err_stg / measured_prompt_tokens) * 100.0, 2)
            actual_cpt = round(chars / measured_prompt_tokens, 3)
            actual_bpt = round(utf8_bytes / measured_prompt_tokens, 3)

    return CalibrationMeasurement(
        sample_id=sample.sample_id,
        category=sample.category,
        char_count=chars,
        utf8_byte_count=utf8_bytes,
        default_factor=eff_default,
        staging_factor=eff_staging,
        naive_char_estimate_default=naive_def,
        naive_char_estimate_staging=naive_stg,
        rag_boundary_estimate_default=rb_def,
        rag_boundary_estimate_staging=rb_stg,
        measured_prompt_tokens=measured_prompt_tokens,
        measurement_source=src,
        error_default_tokens=err_def,
        error_default_pct=err_def_pct,
        error_staging_tokens=err_stg,
        error_staging_pct=err_stg_pct,
        naive_error_default_tokens=naive_err_def,
        naive_error_staging_tokens=naive_err_stg,
        actual_chars_per_token=actual_cpt,
        actual_bytes_per_token=actual_bpt,
    )


def build_extended_calibration_dataset() -> List[CalibrationSample]:
    """
    Return the extended Day 110 `CAL-92-01` dataset preserving all 5 base samples and
    adding source code, complex URLs, and high-entropy synthetic ASCII strings.
    """
    samples = list(build_default_calibration_dataset())
    samples.extend(
        [
            CalibrationSample(
                sample_id="cal_06_source_code",
                category="source_code",
                text=(
                    "def verify_tenant(principal_tenant: str, req_tenant: str) -> bool:\n"
                    "    if not principal_tenant or principal_tenant != req_tenant:\n"
                    "        raise PermissionError('tenant_isolation_violation')\n"
                    "    return True  # fail-closed guard\n"
                ),
            ),
            CalibrationSample(
                sample_id="cal_07_complex_urls",
                category="url_encoded",
                text=(
                    "https://telemetry.corp.invalid/api/v1/search?tenant_id=tenant-alpha"
                    "&filter=event.action%3D%22ssh_login_failed%22%20AND%20source.ip%3D198.51.100.77"
                    "&cursor=eyJvZmZzZXQiOjI0MCwic29ydCI6InRzX2Rlc2MifQ%3D%3D"
                    "&sig=9f86d081884c7d659a2feaa0c55ad015"
                ),
            ),
            CalibrationSample(
                sample_id="cal_08_high_entropy_ascii",
                category="high_entropy_random",
                text=(
                    "h1=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
                    "h2=a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3 "
                    "b64=9kP2xQ7mL4vR8wN1zT6bF3cJ5yH0dK2sG8pW4nM7qV1xZ5rB9tL3jC6 "
                    "id=7f19c4b8-2d31-4a9e-8b10-5c64f02d93ea"
                ),
            ),
        ]
    )
    return samples


class ConservativeMarginSummary(BaseModel):
    """
    Advisory-only summary of worst-case heuristic underestimation vs measured token counts.
    Never asserts verified token consumption (`context_consumption_verified` stays `False`).
    """

    model_config = ConfigDict(extra="forbid")

    measured_sample_count: int = Field(ge=0)
    worst_case_sample_id: Optional[str] = None
    worst_case_chars_per_token: Optional[float] = None
    worst_case_error_default_pct: Optional[float] = None
    max_actual_to_default_estimate_ratio: Optional[float] = None
    recommended_conservative_chars_per_token: Optional[float] = None
    advisory_only: Literal[True] = True
    estimation_source: Literal["estimated_char_heuristic"] = "estimated_char_heuristic"
    context_consumption_verified: Literal[False] = False


def summarize_conservative_safety_margin(
    measurements: Sequence[CalibrationMeasurement],
    *,
    safety_buffer: float = 1.15,
) -> ConservativeMarginSummary:
    """
    Compute worst-case underestimation and an advisory conservative chars/token factor
    from measured samples. Does not mutate runtime configuration or claim exact counts.
    """
    if isinstance(safety_buffer, bool) or not isinstance(safety_buffer, (int, float)):
        raise ValueError("safety_buffer must be a finite number in [1.0, 3.0]")
    buf = float(safety_buffer)
    if not math.isfinite(buf) or buf < 1.0 or buf > 3.0:
        raise ValueError("safety_buffer must be a finite number in [1.0, 3.0]")

    measured = [
        m
        for m in measurements
        if m.measured_prompt_tokens is not None and m.measured_prompt_tokens > 0
    ]
    if not measured:
        return ConservativeMarginSummary(measured_sample_count=0)

    worst_cpt = min(
        measured,
        key=lambda m: (
            m.actual_chars_per_token
            if m.actual_chars_per_token is not None
            else float("inf")
        ),
    )
    ratios = [
        m.measured_prompt_tokens / max(1, m.rag_boundary_estimate_default)
        for m in measured
        if m.measured_prompt_tokens is not None
    ]
    max_ratio = max(ratios)
    worst_err_pct = min(
        (m.error_default_pct for m in measured if m.error_default_pct is not None),
        default=None,
    )
    rec_cpt: Optional[float] = None
    if worst_cpt.actual_chars_per_token is not None and worst_cpt.actual_chars_per_token > 0:
        # Clamp strictly within supported schema bounds (0.5, 16.0]
        rec_cpt = round(max(0.6, min(16.0, worst_cpt.actual_chars_per_token / buf)), 2)

    return ConservativeMarginSummary(
        measured_sample_count=len(measured),
        worst_case_sample_id=worst_cpt.sample_id,
        worst_case_chars_per_token=worst_cpt.actual_chars_per_token,
        worst_case_error_default_pct=worst_err_pct,
        max_actual_to_default_estimate_ratio=round(max_ratio, 3),
        recommended_conservative_chars_per_token=rec_cpt,
    )


def evaluate_calibration_dataset(
    samples: Sequence[CalibrationSample],
    measured_by_id: Optional[Dict[str, int]] = None,
    *,
    default_factor: float = _DEFAULT_CHARS_PER_TOKEN_ESTIMATE,
    staging_factor: float = 2.8,
) -> List[CalibrationMeasurement]:
    lookup = measured_by_id or {}
    return [
        measure_calibration_sample(
            sample,
            measured_prompt_tokens=lookup.get(sample.sample_id),
            default_factor=default_factor,
            staging_factor=staging_factor,
        )
        for sample in samples
    ]


__all__ = [
    "CalibrationCategory",
    "CalibrationMeasurement",
    "CalibrationSample",
    "ConservativeMarginSummary",
    "build_default_calibration_dataset",
    "build_extended_calibration_dataset",
    "evaluate_calibration_dataset",
    "measure_calibration_sample",
    "summarize_conservative_safety_margin",
]
