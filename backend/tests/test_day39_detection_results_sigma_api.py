"""
AutoSOC Day 39 Tests — Read-Only Detection Results API, Sigma Catalog & Engine Status

Covers all Day 39 requirements:
  1. Detection result list (`GET /api/v1/detections/results`) success, filtering & sorting
  2. Pagination defaults (limit=20, offset=0)
  3. Maximum page size (limit=100 pass, limit=101 fail; offset=10000 pass, 10001 fail)
  4. Invalid pagination rejection (`limit=0`, `-1`, `"abc"`, `true`; `offset=-1`, `true`)
  5. Unknown query parameter & contradictory filter combination rejection (422)
  6. Valid `detector_id` filtering (up to 128 chars) & invalid `detector_id` rejection
  7. Strict `detector_id` (128 chars) vs legacy `rule_id` (64 chars) separation
  8. Invalid UUID v4 rejection on path `detection_id` and query `source_event_id` (pre-DB 422)
  9. Detection result detail (`GET /api/v1/detections/results/{detection_id}`) success
 10. Detection result not found (404) & sanitized DB failure rollback (500)
 11. Safe serialization (no raw_payload/raw_event, no NaN/Inf, bounded feature_snapshot)
 12. Secret & internal path redaction (preserving endpoint evidence paths)
 13. `rule_metadata` catalog provenance preservation & null fallback
 14. `explanation_data` preservation & strict separation from `rule_metadata`
 15. Sigma catalog response (`GET /api/v1/detections/rules/sigma`) + filtering/pagination
 16. Sigma catalog empty or unavailable engine behavior (no path/exception leaks)
 17. Engine status response (`GET /api/v1/detections/rules/sigma/status`)
 18. Existing Day 28–29 detection API compatibility & static/parameterized route ordering
 19. Middleware/boundary isolation (no parallel auth, no internal PK/raw envelope leaks)
 20. Runtime disabled by default & zero side-effect hook activation
 21. Live PostgreSQL end-to-end persistence & read-only HTTP query verification
"""

import asyncio
from datetime import datetime, timedelta, timezone
import inspect
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app  # noqa: E402
from app.api.v1.endpoints.detections import get_sigma_catalog_service  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.db.session import _init_db_schema, close_db, engine as global_db_engine, get_db  # noqa: E402
from app.detection.models import DetectionRecord, DetectionResultRecord  # noqa: E402
from app.detection.result_service import DetectionResultPipelineService  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.detection.sigma_catalog import SigmaCatalogService  # noqa: E402
from app.detection.sigma_config import (  # noqa: E402
    DEFAULT_RULES_DIR,
    DEFAULT_TRUSTED_ROOT,
    SigmaConfig,
)
from app.detection.sigma_factory import (  # noqa: E402
    create_sigma_engine_bundle,
    resolve_runtime_detection_hook,
)
from app.detection.sigma_pipeline import (  # noqa: E402
    SigmaLoadIssue,
    SigmaLoadReport,
    SigmaLogsourceSpec,
    SigmaRuleMetadata,
    LoadedSigmaRule,
    load_sigma_rules_from_directory,
)
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import kafka_ingestion_bridge  # noqa: E402
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.services.redis_client import RedisService  # noqa: E402
from tests.test_day31_backend_security_hardening import (  # noqa: E402
    _FailingDbSession,
    _SpyNoQueryAsyncSession,
)
from tests.test_phase2_detection_day28 import InMemoryDetectionSession, _norm_dict  # noqa: E402

_LIVE_SENSOR_PREFIX = "day39-api-pg-"


class _ScalarListResult:
    def __init__(self, rows: List[Any]) -> None:
        self._rows = list(rows)

    def all(self) -> List[Any]:
        return list(self._rows)


class InMemoryDetectionResultAPISession(InMemoryDetectionSession):
    """
    In-memory AsyncSession double supporting Day 39 `DetectionResultRecord` filtering,
    sorting, offset/limit pagination, and Day 28 `DetectionRecord` compatibility.
    """

    def __init__(
        self,
        detection_results: Optional[List[DetectionResultRecord]] = None,
        normalized_events: Optional[List[NormalizedEvent]] = None,
    ) -> None:
        super().__init__(normalized_events=normalized_events)
        self.detection_results: List[DetectionResultRecord] = list(detection_results or [])

    def _apply_filters_and_sort(self, stmt: Any) -> List[DetectionResultRecord]:
        rows = list(self.detection_results)
        for criterion in getattr(stmt, "_where_criteria", ()):
            left_key = getattr(getattr(criterion, "left", None), "key", None)
            right_val = getattr(getattr(criterion, "right", None), "value", None)
            op_name = getattr(getattr(criterion, "operator", None), "__name__", "")
            if left_key == "detection_id" and op_name == "eq":
                rows = [r for r in rows if r.detection_id == right_val]
            elif left_key == "source_event_id" and op_name == "eq":
                rows = [r for r in rows if r.source_event_id == right_val]
            elif left_key == "detector_id" and op_name == "eq":
                rows = [r for r in rows if r.detector_id == right_val]
            elif left_key == "detector_type" and op_name == "eq":
                rows = [r for r in rows if r.detector_type == right_val]
            elif left_key == "severity":
                if op_name == "eq":
                    rows = [r for r in rows if r.severity == int(right_val)]
                elif op_name == "ge":
                    rows = [r for r in rows if r.severity >= int(right_val)]
            elif left_key == "event_timestamp":
                if op_name == "ge":
                    rows = [
                        r
                        for r in rows
                        if r.event_timestamp is not None and r.event_timestamp >= str(right_val)
                    ]
                elif op_name == "le":
                    rows = [
                        r
                        for r in rows
                        if r.event_timestamp is not None and r.event_timestamp <= str(right_val)
                    ]

        order_clauses = getattr(stmt, "_order_by_clauses", ())
        if order_clauses:
            # Apply secondary -> primary keys using Python's stable sort
            for clause in reversed(order_clauses):
                col_elem = getattr(clause, "element", clause)
                # Unwrap NullsLast/UnaryExpression
                inner = getattr(col_elem, "element", col_elem)
                col_name = getattr(inner, "key", None) or getattr(inner, "name", None)
                desc = "DESC" in str(clause).upper()
                if col_name == "id":
                    rows.sort(key=lambda r: r.id or 0, reverse=desc)
                elif col_name == "created_at":
                    rows.sort(
                        key=lambda r: r.created_at or datetime.min.replace(tzinfo=timezone.utc),
                        reverse=desc,
                    )
                elif col_name == "event_timestamp":
                    # Mimic SQL NULLS LAST
                    with_val = [r for r in rows if r.event_timestamp is not None]
                    without_val = [r for r in rows if r.event_timestamp is None]
                    with_val.sort(key=lambda r: str(r.event_timestamp), reverse=desc)
                    rows = with_val + without_val
                elif col_name == "severity":
                    rows.sort(key=lambda r: int(r.severity), reverse=desc)
                elif col_name == "confidence":
                    rows.sort(key=lambda r: float(r.confidence), reverse=desc)
                elif col_name == "detector_id":
                    rows.sort(key=lambda r: str(r.detector_id), reverse=desc)
                elif col_name == "detector_type":
                    rows.sort(key=lambda r: str(r.detector_type), reverse=desc)
        return rows

    async def scalar(self, stmt: Any) -> Any:
        compiled_str = str(stmt)
        if "detection_results" in compiled_str:
            rows = self._apply_filters_and_sort(stmt)
            if "count(" in compiled_str.lower():
                return len(rows)
            return rows[0] if rows else None
        return await super().scalar(stmt)

    async def scalars(self, stmt: Any) -> Any:
        compiled_str = str(stmt)
        if "detection_results" in compiled_str:
            rows = self._apply_filters_and_sort(stmt)
            offset_clause = getattr(stmt, "_offset_clause", None)
            limit_clause = getattr(stmt, "_limit_clause", None)
            offset_val = (
                int(offset_clause.value)
                if offset_clause is not None and getattr(offset_clause, "value", None) is not None
                else 0
            )
            limit_val = (
                int(limit_clause.value)
                if limit_clause is not None and getattr(limit_clause, "value", None) is not None
                else len(rows)
            )
            return _ScalarListResult(rows[offset_val : offset_val + limit_val])
        return await super().scalars(stmt)


def _sample_features() -> Dict[str, Any]:
    return {
        "categorical": {
            "event_type": "process.create",
            "event_category": "process",
            "source": "sysmon",
            "protocol": None,
            "severity": 4,
            "is_internal_src": True,
            "is_internal_dst": None,
        },
        "network": {
            "src_ip_private": True,
            "dst_ip_private": None,
            "dst_port_well_known": None,
            "dst_port_suspicious": None,
            "geo_country_src": None,
            "geo_country_dst": None,
            "is_external_to_internal": None,
        },
        "process": {
            "process_name": "powershell.exe",
            "has_encoded_command": True,
            "command_line_length": 48,
            "parent_child_suspicious": False,
            "is_lolbin": True,
        },
        "file": {
            "has_hash": False,
            "hash_known_malware": None,
            "file_extension": ".exe",
        },
        "dns": {
            "domain_length": None,
            "subdomain_count": None,
            "tld": None,
            "domain_entropy": None,
        },
        "temporal": {
            "hour_of_day": 10,
            "day_of_week": 5,
            "is_business_hours": True,
        },
    }


def _make_result_record(
    idx: int,
    *,
    detection_id: Optional[str] = None,
    source_event_id: Optional[str] = None,
    detector_type: str = DetectorTypeEnum.RULE_SIGMA.value,
    detector_id: str = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    severity: int = 4,
    confidence: float = 1.0,
    event_timestamp: Optional[str] = None,
    created_at: Optional[datetime] = None,
    rule_metadata: Optional[Dict[str, Any]] = None,
    explanation_data: Optional[Dict[str, Any]] = None,
    explanation: Optional[str] = None,
    evidence: Optional[List[Dict[str, Any]]] = None,
    matched_indicators: Optional[List[str]] = None,
    feature_snapshot: Optional[Dict[str, Any]] = None,
    raw_score: Optional[float] = None,
) -> DetectionResultRecord:
    base_dt = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=idx)
    ev_id = source_event_id or str(uuid4())
    ev_ts = event_timestamp or (
        base_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{base_dt.microsecond // 1000:03d}Z"
    )
    default_rule_meta = {
        "title": "Encoded PowerShell Command Execution",
        "rule_id": detector_id,
        "rule_version": "2026-12-04",
        "rule_hash": "sha256:" + ("a" * 64),
        "status": "experimental",
        "level": "high",
        "logsource": {"category": "process_creation", "product": "windows"},
        "tags": ["attack.execution", "attack.t1059.001"],
        "target_event_types": ["process.create"],
        "source_path": "win_powershell_encoded_command.yml",
    }
    default_exp_data = {
        "rule_title": "Encoded PowerShell Command Execution",
        "matched_fields": ["metadata.process_path", "command_line"],
        "indicator_count": 2,
    }
    return DetectionResultRecord(
        id=idx,
        detection_id=detection_id or str(uuid4()),
        normalized_event_row_id=idx + 1000,
        source_event_id=ev_id,
        ingestion_id=str(uuid4()),
        source_event_ref={
            "event_id": ev_id,
            "timestamp": ev_ts,
            "host": f"wkst-day39-{idx:02d}.corp.local",
            "event_type": "process.create",
        },
        event_timestamp=ev_ts,
        detector_type=detector_type,
        detector_id=detector_id,
        detector_version="2026-12-04",
        severity=severity,
        confidence=confidence,
        matched_indicators=(
            matched_indicators
            if matched_indicators is not None
            else ["command_line=re:-enc"]
        ),
        evidence=(
            evidence
            if evidence is not None
            else [
                {
                    "field": "metadata.process_path",
                    "value": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "indicator": r"*\powershell.exe",
                }
            ]
        ),
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation=(
            explanation
            if explanation is not None
            else "Sigma rule matched Encoded PowerShell Command Execution"
        ),
        explanation_data=(
            explanation_data if explanation_data is not None else default_exp_data
        ),
        rule_metadata=(
            rule_metadata if rule_metadata is not None else default_rule_meta
        ),
        raw_score=raw_score,
        feature_snapshot=(
            feature_snapshot if feature_snapshot is not None else _sample_features()
        ),
        created_at=created_at or base_dt,
        updated_at=created_at or base_dt,
    )


def _client_with_session(
    session: Any,
    *,
    sigma_service: Optional[SigmaCatalogService] = None,
) -> TestClient:
    app = create_app()

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    if sigma_service is not None:
        app.dependency_overrides[get_sigma_catalog_service] = lambda: sigma_service
    return TestClient(app, raise_server_exceptions=False)


# ---------------------------------------------------------------------------
# 1. Detection Results List, Pagination, Validation & Identifier Separation
# ---------------------------------------------------------------------------


def test_day39_results_list_defaults_max_page_filtering_and_sorting() -> None:
    event_a = str(uuid4())
    long_128_detector = "detector-" + ("b" * 119)
    assert len(long_128_detector) == 128

    records = [_make_result_record(i) for i in range(1, 26)]
    records[0] = _make_result_record(
        1,
        source_event_id=event_a,
        detector_id=long_128_detector,
        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
        severity=5,
        confidence=1.0,
        event_timestamp="2026-12-05T11:00:00.000Z",
    )
    records[1] = _make_result_record(
        2,
        source_event_id=event_a,
        detector_id="ml-xgb-classifier-v1",
        detector_type=DetectorTypeEnum.ML_CLASSIFICATION.value,
        severity=3,
        confidence=0.87,
        event_timestamp="2026-12-05T09:00:00.000Z",
        rule_metadata={},
        explanation_data={"shap_top": [{"feature": "has_encoded_command", "value": 0.42}]},
        raw_score=0.87,
    )

    session = InMemoryDetectionResultAPISession(detection_results=records)
    client = _client_with_session(session)
    # 1 & 2. List success + pagination defaults (limit=20, offset=0)
    resp = client.get("/api/v1/detections/results")
    assert resp.status_code == 200
    body = resp.json()
    assert body["limit"] == 20
    assert body["offset"] == 0
    assert body["total"] == 25
    assert body["count"] == 20
    assert body["has_more"] is True
    assert len(body["items"]) == 20
    assert body["items"][0]["detection_id"] == records[-1].detection_id

    # Page 2
    page2 = client.get("/api/v1/detections/results", params={"limit": 20, "offset": 20})
    assert page2.status_code == 200
    assert page2.json()["count"] == 5
    assert page2.json()["has_more"] is False

    # 3. Maximum page size (limit=100 succeeds, 101 fails)
    max_page = client.get("/api/v1/detections/results", params={"limit": 100, "offset": 0})
    assert max_page.status_code == 200
    assert max_page.json()["limit"] == 100
    assert max_page.json()["count"] == 25

    # 6. Valid 128-char detector_id filtering & source_event_id + detector_type filtering
    by_det = client.get(
        "/api/v1/detections/results",
        params={"detector_id": long_128_detector},
    )
    assert by_det.status_code == 200
    assert by_det.json()["total"] == 1
    assert by_det.json()["items"][0]["detector_id"] == long_128_detector

    by_ev = client.get(
        "/api/v1/detections/results",
        params={
            "source_event_id": event_a.upper(),
            "detector_type": "ml_classification",
            "min_severity": 3,
            "severity": 3,
        },
    )
    assert by_ev.status_code == 200
    assert by_ev.json()["total"] == 1
    assert by_ev.json()["items"][0]["detector_id"] == "ml-xgb-classifier-v1"

    # Time range + allowlisted sorting
    by_time_asc = client.get(
        "/api/v1/detections/results",
        params={
            "start_time": "2026-12-05T09:00:00Z",
            "end_time": "2026-12-05T10:00:05Z",
            "sort_by": "severity",
            "sort_order": "asc",
        },
    )
    assert by_time_asc.status_code == 200
    severities = [item["severity"] for item in by_time_asc.json()["items"]]
    assert severities == sorted(severities)


def test_day39_validation_unknown_params_pagination_and_rule_vs_detector_separation() -> None:
    spy_session = _SpyNoQueryAsyncSession()
    valid_uuid = str(uuid4())
    client = _client_with_session(spy_session)
    # 3 & 4. Invalid pagination and out-of-bounds limits/offsets
    for bad_params in (
        {"limit": 0},
        {"limit": -1},
        {"limit": 101},
        {"limit": "abc"},
        {"limit": "true"},
        {"offset": -1},
        {"offset": 10001},
        {"offset": "bad"},
        {"offset": "false"},
    ):
        r = client.get("/api/v1/detections/results", params=bad_params)
        assert r.status_code == 422, f"Expected 422 for {bad_params}: {r.text}"
        assert r.json()["message"] == "Validation error"

    # 5. Unknown query parameters and invalid filter combinations
    for bad_q in (
        {"unknown_param": "abc"},
        {"sort_by": "raw_payload"},
        {"sort_order": "sideways"},
        {"severity": 0},
        {"severity": 6},
        {"min_severity": 6},
        {"min_severity": 4, "severity": 2},
        {"detector_type": "RULE_SIGMA"},
        {"detector_type": "invented"},
        {"source_event_id": "not-a-uuid"},
        {"start_time": "2026-12-05T10:00:00"},
        {"start_time": "2026-12-05T12:00:00Z", "end_time": "2026-12-05T10:00:00Z"},
        {"detector_id": "d" * 129},
        {"detector_id": "bad id"},
        {"detector_id": "bad;DROP TABLE"},
        {"detector_id": "bad\x00id"},
    ):
        r = client.get("/api/v1/detections/results", params=bad_q)
        assert r.status_code == 422, f"Expected 422 for {bad_q}: {r.text}"

    # 7. Strict separation: legacy rule_id rejected on /results; detector_id rejected on /detections
    r_rule_on_results = client.get(
        "/api/v1/detections/results", params={"rule_id": "DET-AUTH-001"}
    )
    assert r_rule_on_results.status_code == 422
    assert r_rule_on_results.json()["errors"][0]["type"] == "extra_forbidden"

    r_det_on_legacy = client.get(
        "/api/v1/detections",
        params={"detector_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"},
    )
    assert r_det_on_legacy.status_code == 422
    assert r_det_on_legacy.json()["errors"][0]["type"] == "extra_forbidden"

    r_long_legacy_rule = client.get(
        "/api/v1/detections", params={"rule_id": "R" + ("a" * 64)}
    )
    assert r_long_legacy_rule.status_code == 422

    # 8. Invalid UUID rejection on detail path (pre-DB 422)
    for bad_id in (
        "not-a-uuid",
        "11111111-1111-1111-8111-111111111111",  # UUID v1, not v4
        "11111111111141118111111111111111",  # unhyphenated
        "1' OR '1'='1",
        "d" * 80,
    ):
        r_bad_det = client.get(f"/api/v1/detections/results/{bad_id}")
        assert r_bad_det.status_code == 422, f"Expected 422 for {bad_id}"
        assert r_bad_det.json()["errors"][0]["field"] == "path -> detection_id"

    # Unknown query params rejected on detail, catalog, and status routes
    assert (
        client.get(f"/api/v1/detections/results/{valid_uuid}?admin=1").status_code
        == 422
    )
    assert client.get("/api/v1/detections/rules/sigma?admin=1").status_code == 422
    assert client.get("/api/v1/detections/rules/sigma/status?admin=1").status_code == 422


# ---------------------------------------------------------------------------
# 2. Detail Retrieval, 404, 500 Rollback, Safe Serialization & Redaction
# ---------------------------------------------------------------------------


def test_day39_result_detail_not_found_redaction_and_metadata_separation() -> None:
    det_sigma_id = str(uuid4())
    det_ml_id = str(uuid4())
    trusted_str = str(DEFAULT_TRUSTED_ROOT)
    rules_str = str(DEFAULT_RULES_DIR)

    sigma_rec = _make_result_record(
        1,
        detection_id=det_sigma_id,
        explanation=(
            f"Rule loaded from {rules_str}\\win_ps.yml matched Bearer tok-secret-999 "
            "and postgresql://autosoc:pw123@db:5432/autosoc"
        ),
        matched_indicators=[
            "command_line=api_key=supersecret42",
            "token=sk-1234567890abcdefghijklmn",
        ],
        evidence=[
            {
                "field": "command_line",
                "value": "powershell.exe -Headers 'Authorization: Bearer secret-hdr-111' -p pass123",
                "indicator": "re:-enc",
            },
            {
                "field": "metadata.process_path",
                "value": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "indicator": r"*\powershell.exe",
            },
        ],
        rule_metadata={
            "title": "Encoded PowerShell Command Execution",
            "rule_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
            "rule_version": "2026-12-04",
            "rule_hash": "sha256:" + ("a" * 64),
            "status": "experimental",
            "level": "high",
            "logsource": {"category": "process_creation", "product": "windows"},
            "source_path": f"{rules_str}/win_powershell_encoded_command.yml",
            "raw_payload": "<Event>must-be-stripped</Event>",
        },
        explanation_data={
            "rule_title": "Encoded PowerShell Command Execution",
            "matched_fields": ["command_line", "metadata.process_path"],
            "indicator_count": 2,
            "raw_event": "must-also-be-stripped",
            "api_key": "leaked-key-value",
        },
        feature_snapshot={
            **_sample_features(),
            "behavioral": {"rolling_count": 99},
            "temporal": {
                "hour_of_day": 10,
                "day_of_week": 5,
                "is_business_hours": True,
                "time_since_last_event_from_host": 42,
            },
        },
    )

    ml_rec = _make_result_record(
        2,
        detection_id=det_ml_id,
        detector_type=DetectorTypeEnum.ML_CLASSIFICATION.value,
        detector_id="ml-xgb-classifier-v1",
        confidence=0.91,
        raw_score=float("nan"),  # Corrupt non-finite float must serialize safely as null
        rule_metadata={},
        explanation_data={"shap_top": [{"feature": "has_encoded_command", "value": 0.42}]},
        feature_snapshot=None,
    )

    session = InMemoryDetectionResultAPISession(detection_results=[sigma_rec, ml_rec])
    client = _client_with_session(session)
    # 9. Detail success (including uppercase UUID lookup)
    r_det = client.get(f"/api/v1/detections/results/{det_sigma_id.upper()}")
    assert r_det.status_code == 200
    body = r_det.json()
    assert body["detection_id"] == det_sigma_id

    # 11 & 12. Secret, internal path, and raw_payload stripping; endpoint evidence preserved
    serialized = json.dumps(body)
    for secret in (
        "tok-secret-999",
        "pw123",
        "supersecret42",
        "sk-1234567890abcdefghijklmn",
        "secret-hdr-111",
        "pass123",
        "leaked-key-value",
        "must-be-stripped",
        "must-also-be-stripped",
        trusted_str,
        rules_str,
    ):
        assert secret not in serialized, f"Leaked sensitive token/path: {secret}"

    assert body["evidence"][1]["value"] == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert "normalized_event_row_id" not in body
    assert "behavioral" not in (body["feature_snapshot"] or {})
    assert "time_since_last_event_from_host" not in (
        (body["feature_snapshot"] or {}).get("temporal") or {}
    )

    # 13 & 14. Strict separation of rule_metadata vs explanation_data
    assert body["rule_metadata"]["source_path"] == "win_powershell_encoded_command.yml"
    assert "rule_hash" in body["rule_metadata"]
    assert "matched_fields" not in body["rule_metadata"]
    assert set(body["explanation_data"].keys()) == {
        "rule_title",
        "matched_fields",
        "indicator_count",
        "api_key",
    }
    assert body["explanation_data"]["api_key"] == "[REDACTED]"

    # Legacy / non-Sigma ML row keeps rule_metadata=None, explanation_data intact, raw_score=None
    r_ml = client.get(f"/api/v1/detections/results/{det_ml_id}")
    assert r_ml.status_code == 200
    ml_body = r_ml.json()
    assert ml_body["rule_metadata"] is None
    assert ml_body["raw_score"] is None
    assert ml_body["explanation_data"] == {
        "shap_top": [{"feature": "has_encoded_command", "value": 0.42}]
    }

    # 10. Not found 404 for absent valid UUID v4
    r_404 = client.get(f"/api/v1/detections/results/{uuid4()}")
    assert r_404.status_code == 404
    assert r_404.json() == {"message": "Not found"}


def test_day39_results_db_failure_rollback_and_sanitized_500() -> None:
    secret_dsn = "postgresql://autosoc:SuperSecretDay39Pass!@10.0.0.5:5432/autosoc_db"
    failing_session = _FailingDbSession(secret_dsn)
    client = _client_with_session(failing_session)
    r_list = client.get(
        "/api/v1/detections/results",
        headers={"X-Request-ID": "day39-db-err-list"},
    )
    assert r_list.status_code == 500
    assert r_list.json() == {"message": "Internal Server Error"}
    assert "SuperSecretDay39Pass!" not in r_list.text
    assert r_list.headers["X-Request-ID"] == "day39-db-err-list"
    assert failing_session.rollback_called is True

    failing_session.rollback_called = False
    r_det = client.get(
        f"/api/v1/detections/results/{uuid4()}",
        headers={"X-Request-ID": "day39-db-err-detail"},
    )
    assert r_det.status_code == 500
    assert r_det.json() == {"message": "Internal Server Error"}
    assert "SuperSecretDay39Pass!" not in r_det.text
    assert failing_session.rollback_called is True


# ---------------------------------------------------------------------------
# 3. Sigma Rule Catalog & Engine Status + Runtime Safety
# ---------------------------------------------------------------------------


def test_day39_sigma_catalog_and_status_default_disabled_and_sanitized() -> None:
    assert settings.SIGMA_DETECTION_ENABLED is False
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False

    expected_catalog = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR, trusted_root=DEFAULT_TRUSTED_ROOT
    )
    assert expected_catalog.issue_count == 0
    assert expected_catalog.loaded_count >= 21
    expected_total = expected_catalog.loaded_count

    session = InMemoryDetectionResultAPISession()
    client = _client_with_session(session)
    # 15. Sigma catalog response
    r_cat = client.get("/api/v1/detections/rules/sigma")
    assert r_cat.status_code == 200
    cat = r_cat.json()
    assert cat["total"] == expected_total
    assert cat["count"] == min(cat["limit"], expected_total)
    assert cat["limit"] == 20
    assert cat["offset"] == 0
    assert cat["has_more"] is (expected_total > cat["limit"])
    assert cat["runtime_enabled"] is False
    assert cat["engine_available"] is False
    assert cat["catalog_available"] is True

    r_cat_tail = client.get(
        "/api/v1/detections/rules/sigma", params={"limit": 20, "offset": 20}
    )
    assert r_cat_tail.status_code == 200
    assert r_cat_tail.json()["count"] == max(0, expected_total - 20)
    assert r_cat_tail.json()["total"] == expected_total
    assert r_cat_tail.json()["has_more"] is False

    cat_text = json.dumps(cat)
    assert str(DEFAULT_RULES_DIR) not in cat_text
    assert str(DEFAULT_TRUSTED_ROOT) not in cat_text
    for item in cat["items"]:
        assert "source_path" not in item
        assert "raw_yaml" not in item
        assert "detection" not in item
        assert item["rule_hash"].startswith("sha256:")
        assert item["rule_id"]
        assert item["title"]
        assert len(item["description"]) <= 512
        assert isinstance(item["logsource"], dict)
        assert isinstance(item["mitre_techniques"], list)
        assert isinstance(item["tags"], list)

    # Pagination + filtering on catalog
    r_page = client.get(
        "/api/v1/detections/rules/sigma", params={"limit": 3, "offset": 3}
    )
    assert r_page.status_code == 200
    assert r_page.json()["count"] == 3
    assert r_page.json()["total"] == expected_total
    assert r_page.json()["has_more"] is True

    r_filt = client.get(
        "/api/v1/detections/rules/sigma",
        params={"product": "windows", "level": "critical"},
    )
    assert r_filt.status_code == 200
    expected_critical = sum(
        1
        for r in expected_catalog.rules
        if (r.metadata.logsource.product or "").lower() == "windows"
        and r.metadata.level.lower() == "critical"
    )
    assert expected_critical >= 1
    assert r_filt.json()["total"] == expected_critical
    assert all(
        item["level"] == "critical" and item["logsource"]["product"] == "windows"
        for item in r_filt.json()["items"]
    )

    # 17 & 20. Sigma status response (runtime remains disabled by default)
    r_status = client.get("/api/v1/detections/rules/sigma/status")
    assert r_status.status_code == 200
    st = r_status.json()
    assert st["configured"] is True
    assert st["runtime_enabled"] is False
    assert st["engine_available"] is False
    assert st["catalog_available"] is True
    assert st["status"] == "disabled"
    assert st["loaded_rules_count"] == expected_total
    assert st["invalid_rules_count"] == 0
    assert st["http_ingestion_hook_active"] is False
    assert st["kafka_ingestion_hook_active"] is False
    assert st["diagnostics"] == []
    status_text = json.dumps(st)
    assert str(DEFAULT_RULES_DIR) not in status_text
    assert str(DEFAULT_TRUSTED_ROOT) not in status_text

    # Confirm hooks remain None after catalog and status calls
    assert (
        inspect.signature(IngestionService.ingest_envelope)
        .parameters["detection_hook"]
        .default
        is None
    )
    assert kafka_ingestion_bridge._detection_hook is None
    assert resolve_runtime_detection_hook(Settings(_env_file=None)) is None
    assert create_sigma_engine_bundle(Settings(_env_file=None)).engine is None


def test_day39_sigma_catalog_empty_unavailable_and_secret_path_scrubbing(
    tmp_path: Path,
) -> None:
    session = InMemoryDetectionResultAPISession()

    # A. Empty valid directory
    trusted = tmp_path / "trusted"
    empty_rules = trusted / "empty_rules"
    trusted.mkdir()
    empty_rules.mkdir()
    empty_settings = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=False,
        SIGMA_TRUSTED_ROOT=str(trusted),
        SIGMA_RULES_DIR=str(empty_rules),
    )
    empty_svc = SigmaCatalogService(settings_obj=empty_settings)
    client = _client_with_session(session, sigma_service=empty_svc)
    r_cat = client.get("/api/v1/detections/rules/sigma")
    assert r_cat.status_code == 200
    assert r_cat.json()["items"] == []
    assert r_cat.json()["total"] == 0
    assert r_cat.json()["catalog_available"] is True
    assert r_cat.json()["engine_available"] is False

    r_st = client.get("/api/v1/detections/rules/sigma/status")
    assert r_st.status_code == 200
    assert r_st.json()["status"] == "disabled"
    assert r_st.json()["loaded_rules_count"] == 0
    assert str(tmp_path) not in r_st.text

    # B. Missing / unavailable directory -> unavailable status, empty catalog, zero path leaks
    missing_dir = trusted / "missing_rules"
    broken_settings = Settings.model_construct(
        SIGMA_DETECTION_ENABLED=False,
        SIGMA_TRUSTED_ROOT=str(trusted),
        SIGMA_RULES_DIR=str(missing_dir),
        SIGMA_RULE_EXTENSIONS=".yml,.yaml",
        SIGMA_MAX_RULES=64,
        SIGMA_MAX_RULE_BYTES=65_536,
        SIGMA_FAIL_ON_INVALID_RULES=False,
    )
    broken_svc = SigmaCatalogService(settings_obj=broken_settings)
    client = _client_with_session(session, sigma_service=broken_svc)
    r_cat = client.get("/api/v1/detections/rules/sigma")
    assert r_cat.status_code == 200
    assert r_cat.json()["items"] == []
    assert r_cat.json()["catalog_available"] is False
    assert r_cat.json()["engine_available"] is False
    assert str(tmp_path) not in r_cat.text

    r_st = client.get("/api/v1/detections/rules/sigma/status")
    assert r_st.status_code == 200
    st = r_st.json()
    assert st["configured"] is False
    assert st["engine_available"] is False
    assert st["catalog_available"] is False
    assert st["status"] == "unavailable"
    assert str(tmp_path) not in r_st.text
    assert str(missing_dir) not in r_st.text

    # C. Diagnostic & description sanitization with leaked paths/secrets + enabled degraded state
    leaky_meta = SigmaRuleMetadata(
        rule_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9999",
        title="Rule with Bearer tok-999",
        description=f"Loaded from {trusted}\\bad.yml with api_key=secret-abc",
        author=f"Analyst ({trusted})",
        status="experimental",
        level="high",
        severity=4,
        logsource=SigmaLogsourceSpec(product="windows", category="process_creation"),
        target_event_types=("process.create",),
        mitre_tactics=("TA0002",),
        mitre_techniques=("T1059.001",),
        tags=("attack.t1059.001",),
        rule_version="1.0.0",
        rule_hash="sha256:" + ("c" * 64),
        source_path=f"{trusted}/secret_dir/leaky_rule.yml",
    )
    fake_loaded = LoadedSigmaRule(
        metadata=leaky_meta,
        sigma_rule=None,  # type: ignore[arg-type]
        parsed_condition=None,  # type: ignore[arg-type]
    )
    fake_report = SigmaLoadReport(
        rules=(fake_loaded,),
        issues=(
            SigmaLoadIssue(
                source_name=f"{trusted}/broken/bad_rule.yml",
                error_type="parse_error",
                message=f"Failed parsing {trusted}\\bad_rule.yml with Bearer tok-bad-1",
            ),
        ),
    )
    enabled_test_settings = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        SIGMA_TRUSTED_ROOT=str(trusted),
        SIGMA_RULES_DIR=str(empty_rules),
        SIGMA_FAIL_ON_INVALID_RULES=False,
    )
    degraded_svc = SigmaCatalogService(
        settings_obj=enabled_test_settings,
        report_loader=lambda _cfg: fake_report,
    )
    client = _client_with_session(session, sigma_service=degraded_svc)
    r_cat = client.get("/api/v1/detections/rules/sigma")
    assert r_cat.status_code == 200
    cat = r_cat.json()
    assert cat["engine_available"] is True
    assert cat["runtime_enabled"] is True
    assert cat["count"] == 1
    for secret_or_path in ("tok-999", "secret-abc", str(trusted), "leaky_rule.yml"):
        assert secret_or_path not in r_cat.text

    r_st = client.get("/api/v1/detections/rules/sigma/status")
    assert r_st.status_code == 200
    st = r_st.json()
    assert st["status"] == "degraded"
    assert st["loaded_rules_count"] == 1
    assert st["invalid_rules_count"] == 1
    assert st["diagnostics"][0]["source_name"] == "bad_rule.yml"
    assert "tok-bad-1" not in r_st.text
    assert str(trusted) not in r_st.text
    # Even when test settings enable Sigma, live HTTP/Kafka hooks remain False
    assert st["http_ingestion_hook_active"] is False
    assert st["kafka_ingestion_hook_active"] is False


# ---------------------------------------------------------------------------
# 4. Day 28 Compatibility & Route Ordering Guarantees
# ---------------------------------------------------------------------------


def test_day39_preserves_day28_endpoints_and_route_precedence() -> None:
    base = datetime(2026, 12, 5, 11, 0, 0, tzinfo=timezone.utc)
    auth_rows = [
        NormalizedEvent(
            id=i + 1,
            event_id=str(uuid4()),
            raw_envelope_id=i + 1,
            ingestion_id=str(uuid4()),
            event_timestamp=(base + timedelta(seconds=i * 10)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            source_type="auth",
            sensor_id="day39-compat",
            event_category="auth",
            event_type="auth.failure",
            host="bastion-39",
            user_name="alice",
            source_ip="192.0.2.90",
            severity=2,
            event_metadata={"pipeline_version": "0.2.1"},
            normalization_status="normalized",
            normalization_errors=[],
            normalization_warnings=[],
        )
        for i in range(5)
    ]
    res_id = str(uuid4())
    session = InMemoryDetectionResultAPISession(
        detection_results=[_make_result_record(1, detection_id=res_id)],
        normalized_events=auth_rows,
    )
    client = _client_with_session(session)
    # Legacy rules endpoint untouched
    r_rules = client.get("/api/v1/detections/rules")
    assert r_rules.status_code == 200
    assert [r["rule_id"] for r in r_rules.json()["items"]] == [
        "DET-AUTH-001",
        "DET-AUTH-002",
        "DET-DNS-001",
        "DET-NET-001",
    ]

    # Legacy evaluate + list + detail + lifecycle transitions untouched
    r_eval = client.post("/api/v1/detections/evaluate", json={})
    assert r_eval.status_code == 200
    assert r_eval.json()["created_count"] == 2

    r_list = client.get("/api/v1/detections", params={"rule_id": "DET-AUTH-001"})
    assert r_list.status_code == 200
    assert r_list.json()["total"] == 1
    legacy_det_id = r_list.json()["items"][0]["detection_id"]

    r_legacy_det = client.get(f"/api/v1/detections/{legacy_det_id}")
    assert r_legacy_det.status_code == 200
    assert r_legacy_det.json()["rule_id"] == "DET-AUTH-001"

    # Static Day 39 routes do NOT collide with Day 28 /{detection_id}
    r_results = client.get("/api/v1/detections/results")
    assert r_results.status_code == 200
    assert r_results.json()["items"][0]["detection_id"] == res_id

    r_sigma = client.get("/api/v1/detections/rules/sigma")
    assert r_sigma.status_code == 200
    assert r_sigma.json()["total"] >= 21
    assert (
        r_sigma.json()["total"]
        == load_sigma_rules_from_directory(
            DEFAULT_RULES_DIR, trusted_root=DEFAULT_TRUSTED_ROOT
        ).loaded_count
    )

    r_status = client.get("/api/v1/detections/rules/sigma/status")
    assert r_status.status_code == 200
    assert r_status.json()["status"] == "disabled"


def test_day39_middleware_readonly_boundaries_and_non_activation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify read-only HTTP boundaries (405 on mutations), middleware preservation
    (CORS & X-Request-ID), and zero side-effect ingestion or Sigma evaluation.
    """
    from app.detection.sigma_engine import SigmaDetectionEngine

    called: list[str] = []

    async def _fail_if_ingest(*args: Any, **kwargs: Any) -> Any:
        called.append("ingest")
        raise AssertionError("Read-only API must not invoke IngestionService.ingest_envelope")

    def _fail_if_eval(*args: Any, **kwargs: Any) -> Any:
        called.append("eval")
        raise AssertionError("Read-only API must not invoke SigmaDetectionEngine evaluation")

    monkeypatch.setattr(SigmaDetectionEngine, "evaluate_event_outcome", _fail_if_eval)
    monkeypatch.setattr(SigmaDetectionEngine, "evaluate_event_outcome_async", _fail_if_eval)

    rec = _make_result_record(1)
    session = InMemoryDetectionResultAPISession(detection_results=[rec])
    client = _client_with_session(session)

    # Read-only endpoints preserve CORS / X-Request-ID middleware and never run evaluation
    for path in (
        "/api/v1/detections/results",
        f"/api/v1/detections/results/{rec.detection_id}",
        "/api/v1/detections/rules/sigma",
        "/api/v1/detections/rules/sigma/status",
    ):
        r = client.get(
            path,
            headers={"Origin": "http://localhost:3000", "X-Request-ID": "day39-ro-check"},
        )
        assert r.status_code == 200
        assert r.headers.get("X-Request-ID") == "day39-ro-check"
        assert r.headers.get("access-control-allow-origin") == "http://localhost:3000"

    # Mutating HTTP methods are rejected cleanly on read-only endpoints
    for method in ("post", "patch", "delete"):
        assert getattr(client, method)("/api/v1/detections/results").status_code == 405
        assert getattr(client, method)(f"/api/v1/detections/results/{rec.detection_id}").status_code == 405
        assert getattr(client, method)("/api/v1/detections/rules/sigma").status_code == 405
        assert getattr(client, method)("/api/v1/detections/rules/sigma/status").status_code == 405

    assert called == []

    # Verify HTTP /api/v1/events/ingest still runs without activating Sigma detection
    monkeypatch.setattr(IngestionService, "ingest_envelope", _fail_if_ingest, raising=False)
    # Wait: test direct IngestionService instance with default signature has detection_hook=None
    monkeypatch.undo()
    from tests.test_day36_detection_results_foundation import InMemoryDetectionResultsSession

    ing_sess = InMemoryDetectionResultsSession()
    app = create_app()

    async def _override_ing_db():
        yield ing_sess

    app.dependency_overrides[get_db] = _override_ing_db
    ing_client = TestClient(app, raise_server_exceptions=False)
    now_recent = datetime.now(timezone.utc) - timedelta(minutes=1)
    raw_xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        f"<EventRecordID>3999</EventRecordID><TimeCreated SystemTime='{now_recent.strftime('%Y-%m-%dT%H:%M:%S.000Z')}'/>"
        "<Computer>wkst-day39-disabled.corp.local</Computer></System><EventData>"
        "<Data Name='User'>CORP\\alice</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
        "<Data Name='CommandLine'>powershell.exe -EncodedCommand SQBFAFgA</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>"
        "<Data Name='ProcessId'>1111</Data><Data Name='ParentProcessId'>500</Data>"
        "</EventData></Event>"
    )
    r_ing = ing_client.post(
        "/api/v1/events/ingest",
        json={
            "ingestion_id": str(uuid4()),
            "source_type": "sysmon",
            "sensor_id": "day39-disabled-check",
            "ingest_time": now_recent.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "raw_hash": compute_raw_hash(raw_xml),
            "raw_payload": raw_xml,
        },
    )
    assert r_ing.status_code == 201
    assert ing_sess.detection_result_rows == []


# ---------------------------------------------------------------------------
# 5. Live PostgreSQL End-to-End Verification
# ---------------------------------------------------------------------------


def test_day39_live_postgres_detection_results_api_e2e() -> None:
    pg_uri = settings.async_database_uri
    if not pg_uri.startswith("postgresql+asyncpg://"):
        pytest.skip(f"PostgreSQL backend not active: {pg_uri}")

    async def _cleanup() -> None:
        eng = create_async_engine(pg_uri, poolclass=NullPool)
        fac = async_sessionmaker(
            eng, class_=AsyncSession, expire_on_commit=False, autoflush=False
        )
        try:
            async with fac() as s:
                subq_ev = select(NormalizedEvent.event_id).where(
                    NormalizedEvent.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
                )
                await s.execute(
                    delete(DetectionResultRecord).where(
                        DetectionResultRecord.source_event_id.in_(subq_ev)
                    )
                )
                subq_ing = select(RawEventEnvelope.ingestion_id).where(
                    RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
                )
                await s.execute(
                    delete(EventEnrichment).where(
                        EventEnrichment.ingestion_id.in_(subq_ing)
                    )
                )
                await s.execute(
                    delete(NormalizedEvent).where(
                        NormalizedEvent.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
                    )
                )
                await s.execute(
                    delete(RawEventEnvelope).where(
                        RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%")
                    )
                )
                await s.commit()
        finally:
            await eng.dispose()

    async def _seed_and_verify() -> None:
        try:
            global_db_engine.sync_engine.dispose(close=False)
            try:
                await asyncio.wait_for(_init_db_schema(), timeout=15.0)
            finally:
                await close_db()
                await global_db_engine.dispose()
        except Exception as exc:
            pytest.skip(f"Live PostgreSQL unavailable for Day 39 API test: {exc}")
            return

        eng = create_async_engine(pg_uri, poolclass=NullPool)
        fac = async_sessionmaker(
            eng, class_=AsyncSession, expire_on_commit=False, autoflush=False
        )
        await _cleanup()
        try:
            bundle = create_sigma_engine_bundle(config=SigmaConfig(enabled=True))
            assert bundle.pipeline_service is not None

            now_recent = datetime.now(timezone.utc) - timedelta(minutes=2)
            event_ts_iso = now_recent.strftime("%Y-%m-%dT%H:%M:%S.000Z")
            ingest_ts_iso = (now_recent + timedelta(seconds=1)).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z"
            )
            raw_xml = (
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
                f"<EventRecordID>3901</EventRecordID><TimeCreated SystemTime='{event_ts_iso}'/>"
                "<Computer>wkst-day39-pg.corp.local</Computer></System><EventData>"
                "<Data Name='User'>CORP\\alice</Data>"
                "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
                "<Data Name='CommandLine'>powershell.exe -EncodedCommand SQBFAFgA -Headers 'Authorization: Bearer day39-live-secret-999'</Data>"
                "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>"
                "<Data Name='ProcessId'>5120</Data>"
                "<Data Name='ParentProcessId'>1040</Data>"
                "</EventData></Event>"
            )
            env = {
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": f"{_LIVE_SENSOR_PREFIX}e2e",
                "ingest_time": ingest_ts_iso,
                "raw_hash": compute_raw_hash(raw_xml),
                "raw_payload": raw_xml,
            }
            ing = IngestionService(dedup_cache=RedisService())
            ns = NormalizationService()

            async with fac() as s:
                resp = await ing.ingest_envelope(
                    s,
                    env,
                    normalization_service=ns,
                    detection_hook=bundle.pipeline_service,
                )
                assert resp.normalization_status == "normalized"
                assert resp.event_id is not None
                event_id = resp.event_id

            # Query via HTTP API backed by live PostgreSQL
            isolated_app = create_app()

            async def _override_pg():
                async with fac() as s:
                    yield s

            isolated_app.dependency_overrides[get_db] = _override_pg
            try:
                client = TestClient(isolated_app, raise_server_exceptions=False)
                r_list = client.get(
                    "/api/v1/detections/results",
                    params={
                        "source_event_id": event_id,
                        "detector_type": "rule_sigma",
                        "sort_by": "severity",
                        "sort_order": "desc",
                    },
                )
                assert r_list.status_code == 200
                body = r_list.json()
                assert body["total"] >= 1
                first = body["items"][0]
                assert first["source_event_id"] == event_id
                assert first["detector_type"] == "rule_sigma"
                assert "day39-live-secret-999" not in r_list.text
                assert isinstance(first["rule_metadata"], dict)
                assert isinstance(first["explanation_data"], dict)
                assert set(first["feature_snapshot"].keys()) == {
                    "categorical",
                    "network",
                    "process",
                    "file",
                    "dns",
                    "temporal",
                }

                det_id = first["detection_id"]
                r_det = client.get(f"/api/v1/detections/results/{det_id}")
                assert r_det.status_code == 200
                assert r_det.json()["detection_id"] == det_id
                assert "day39-live-secret-999" not in r_det.text

                # Filter by detector_id
                r_filt = client.get(
                    "/api/v1/detections/results",
                    params={
                        "source_event_id": event_id,
                        "detector_id": first["detector_id"],
                    },
                )
                assert r_filt.status_code == 200
                assert r_filt.json()["total"] == 1

                assert client.get(f"/api/v1/detections/results/{uuid4()}").status_code == 404
                assert client.get("/api/v1/detections/results/not-a-uuid").status_code == 422
            finally:
                isolated_app.dependency_overrides.pop(get_db, None)
        finally:
            await eng.dispose()
            await _cleanup()

    asyncio.run(_seed_and_verify())
