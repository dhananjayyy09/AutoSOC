"""
AutoSOC Day 38 Central Integration Tests — Cross-Team Config, Security, Unified Evaluation & Persistence

Verifies integrated execution across DJ, Pranjal, and Shreyash on `integration/day38`:
  1. Single source of truth for `SigmaConfig` / `DEFAULT_RULES_DIR` == `DEFAULT_SIGMA_RULES_DIR`,
     controlled `create_sigma_engine_bundle()` factory, and hardened `SigmaDetectionEngine.from_directory()`
     containment (`""`, `"   "`, `"../escape"`, file-as-dir, untrusted root, `max_rules`).
  2. Default-disabled runtime boundaries across Settings, FastAPI lifespan, `IngestionService`,
     and `KafkaIngestionBridge`.
  3. End-to-end flow (Section 7E): normalized event -> 6-namespace `EventFeatures` extraction &
     fallback validation -> sync/async unified Sigma evaluation parity -> secret redaction ->
     non-duplicative `rule_metadata` vs `explanation_data` persistence in live PostgreSQL ->
     DTO serialization compatible with Shreyash's TypeScript `DetectionResult` contract and Day 28 bridge,
     while confirming unresolved Week 6 HTTP endpoints remain absent (Day 39+).
"""

import asyncio
import inspect
import json
from pathlib import Path
import sys
from typing import Any, Dict, List
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import app  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.db.session import _init_db_schema, close_db, engine as global_db_engine  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.result_service import (  # noqa: E402
    DetectionResultPipelineService,
    normalized_event_to_pipeline_dict,
    to_detection_result_dto,
)
from app.detection.results_repository import get_detection_result_by_id  # noqa: E402
from app.detection.schemas import DetectionResult, DetectorTypeEnum  # noqa: E402
from app.detection.sigma_config import DEFAULT_RULES_DIR, SigmaConfig  # noqa: E402
from app.detection.sigma_engine import (  # noqa: E402
    SigmaDetectionEngine,
    sigma_result_to_detection_candidate,
)
from app.detection.sigma_factory import (  # noqa: E402
    create_sigma_engine_bundle,
    resolve_runtime_detection_hook,
)
from app.detection.sigma_pipeline import DEFAULT_SIGMA_RULES_DIR  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import KafkaIngestionBridge, kafka_ingestion_bridge  # noqa: E402
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.services.redis_client import RedisService  # noqa: E402

_SENSOR_PREFIX = "day38-central-int-"


def _make_sysmon_ps_envelope(tag: str) -> Dict[str, Any]:
    raw_xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        "<EventRecordID>3801</EventRecordID><TimeCreated SystemTime='2026-12-05T07:00:00.000Z'/>"
        "<Computer>wkst-day38-ci.corp.local</Computer></System><EventData>"
        "<Data Name='User'>CORP\\alice</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
        "<Data Name='CommandLine'>powershell.exe -EncodedCommand SQBFAFgA -Headers 'Authorization: Bearer day38-secret-tok-999'</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>"
        "<Data Name='ProcessId'>4120</Data>"
        "<Data Name='ParentProcessId'>1080</Data>"
        "</EventData></Event>"
    )
    return {
        "ingestion_id": str(uuid4()),
        "source_type": "sysmon",
        "sensor_id": f"{_SENSOR_PREFIX}{tag}",
        "ingest_time": "2026-12-05T07:00:01.000Z",
        "raw_hash": compute_raw_hash(raw_xml),
        "raw_payload": raw_xml,
    }


def test_day38_sigma_config_factory_and_engine_containment_alignment(tmp_path: Path) -> None:
    # 1. Single canonical rules dir & disabled-by-default runtime safety
    assert DEFAULT_SIGMA_RULES_DIR == DEFAULT_RULES_DIR
    default_settings = Settings(_env_file=None)
    assert default_settings.SIGMA_DETECTION_ENABLED is False
    disabled_bundle = create_sigma_engine_bundle(default_settings)
    assert disabled_bundle.enabled is False
    assert disabled_bundle.engine is None
    assert disabled_bundle.pipeline_service is None
    assert resolve_runtime_detection_hook(default_settings) is None
    assert (
        inspect.signature(IngestionService.ingest_envelope).parameters["detection_hook"].default
        is None
    )
    assert (
        inspect.signature(KafkaIngestionBridge.__init__).parameters["detection_hook"].default
        is None
    )
    assert kafka_ingestion_bridge._detection_hook is None

    # 2. Factory bundle and SigmaDetectionEngine.from_directory() load identical curated rule set
    enabled_cfg = SigmaConfig(enabled=True)
    bundle = create_sigma_engine_bundle(config=enabled_cfg)
    assert bundle.enabled is True
    assert bundle.loaded_rule_count >= 9
    assert bundle.issue_count == 0
    assert bundle.engine is not None

    dir_engine, dir_report = SigmaDetectionEngine.from_directory()
    assert dir_report.issue_count == 0
    assert dir_report.loaded_count == bundle.loaded_rule_count
    assert [r.metadata.rule_id for r in dir_engine.rules] == [
        r.metadata.rule_id for r in bundle.engine.rules
    ]

    # 3. Alternate loader path cannot bypass path security or blank-path checks
    empty_eng, empty_rep = SigmaDetectionEngine.from_directory("")
    assert len(empty_eng.rules) == 0
    assert empty_rep.issues and empty_rep.issues[0].error_type == "directory_missing"

    blank_eng, blank_rep = SigmaDetectionEngine.from_directory("   ")
    assert len(blank_eng.rules) == 0
    assert blank_rep.issues and blank_rep.issues[0].error_type == "directory_missing"

    trav_eng, trav_rep = SigmaDetectionEngine.from_directory("../outside")
    assert len(trav_eng.rules) == 0
    assert trav_rep.issues and trav_rep.issues[0].error_type == "path_security_error"

    sample_file = tmp_path / "not_a_dir.yml"
    sample_file.write_text("title: file\n", encoding="utf-8")
    file_eng, file_rep = SigmaDetectionEngine.from_directory(sample_file)
    assert len(file_eng.rules) == 0
    assert file_rep.issues and file_rep.issues[0].error_type == "path_security_error"

    other_root = tmp_path / "other_root"
    other_root.mkdir()
    outside_eng, outside_rep = SigmaDetectionEngine.from_directory(
        DEFAULT_RULES_DIR, trusted_root=other_root
    )
    assert len(outside_eng.rules) == 0
    assert outside_rep.issues and outside_rep.issues[0].error_type == "path_security_error"

    limited_eng, limited_rep = SigmaDetectionEngine.from_directory(max_rules=2)
    assert len(limited_eng.rules) == 2
    assert any(i.error_type == "rule_limit_exceeded" for i in limited_rep.issues)


def test_day38_cross_team_e2e_features_sigma_persistence_and_contract_shape() -> None:
    pg_uri = settings.async_database_uri
    if not pg_uri.startswith("postgresql+asyncpg://"):
        pytest.skip(f"PostgreSQL backend not active: {pg_uri}")

    async def _cleanup() -> None:
        eng = create_async_engine(pg_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False, autoflush=False)
        try:
            async with fac() as s:
                subq_ev = select(NormalizedEvent.event_id).where(
                    NormalizedEvent.sensor_id.like(f"{_SENSOR_PREFIX}%")
                )
                await s.execute(
                    delete(DetectionResultRecord).where(
                        DetectionResultRecord.source_event_id.in_(subq_ev)
                    )
                )
                subq_ing = select(RawEventEnvelope.ingestion_id).where(
                    RawEventEnvelope.sensor_id.like(f"{_SENSOR_PREFIX}%")
                )
                await s.execute(
                    delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq_ing))
                )
                await s.execute(
                    delete(NormalizedEvent).where(
                        NormalizedEvent.sensor_id.like(f"{_SENSOR_PREFIX}%")
                    )
                )
                await s.execute(
                    delete(RawEventEnvelope).where(
                        RawEventEnvelope.sensor_id.like(f"{_SENSOR_PREFIX}%")
                    )
                )
                await s.commit()
        finally:
            await eng.dispose()

    async def _run() -> None:
        try:
            global_db_engine.sync_engine.dispose(close=False)
            try:
                await asyncio.wait_for(_init_db_schema(), timeout=15.0)
            finally:
                await close_db()
                await global_db_engine.dispose()
        except Exception as exc:
            pytest.skip(f"Live PostgreSQL unavailable for Day 38 central integration: {exc}")
            return

        eng = create_async_engine(pg_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False, autoflush=False)
        await _cleanup()
        try:
            bundle = create_sigma_engine_bundle(config=SigmaConfig(enabled=True))
            assert bundle.engine is not None and bundle.pipeline_service is not None
            ing = IngestionService(dedup_cache=RedisService())
            ns = NormalizationService()

            async with fac() as s:
                # Explicit opt-in hook only (runtime remains disabled globally)
                resp = await ing.ingest_envelope(
                    s,
                    _make_sysmon_ps_envelope("e2e"),
                    normalization_service=ns,
                    detection_hook=bundle.pipeline_service,
                )
                assert resp.normalization_status == "normalized"
                assert resp.event_id is not None

                norm_row = await s.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == resp.event_id)
                )
                assert norm_row is not None

                norm_dict = normalized_event_to_pipeline_dict(norm_row)
                sync_outcome = bundle.engine.evaluate_event_outcome(norm_dict)
                async_outcome = await bundle.engine.evaluate_event_outcome_async(norm_dict)
                assert sync_outcome.eligible is True
                assert async_outcome.eligible is True
                assert sync_outcome.features_resolved is True
                assert [r.detector_id for r in sync_outcome.results] == [
                    r.detector_id for r in async_outcome.results
                ]
                assert len(sync_outcome.results) >= 1

                # Invalid precomputed features (e.g. forbidden behavioral.* or NaN) trigger clean fallback
                fallback_outcome = bundle.engine.evaluate_event_outcome(
                    norm_dict, features={"behavioral": {"score": 1.0}}
                )
                assert fallback_outcome.features_resolved is True
                assert len(fallback_outcome.results) == len(sync_outcome.results)
                assert any(err.rule_id == "feature_snapshot" for err in fallback_outcome.rule_errors)

                # Retrieve persisted record from live PostgreSQL
                stored_rec = await s.scalar(
                    select(DetectionResultRecord).where(
                        DetectionResultRecord.source_event_id == resp.event_id
                    )
                )
                assert stored_rec is not None
                reloaded = await get_detection_result_by_id(s, stored_rec.detection_id)
                assert reloaded is not None

                # Non-duplicative metadata split + credential scrubbing + 6-namespace snapshot
                assert isinstance(reloaded.rule_metadata, dict) and reloaded.rule_metadata
                assert "rule_hash" in reloaded.rule_metadata
                assert "logsource" in reloaded.rule_metadata
                assert set((reloaded.explanation_data or {}).keys()) == {
                    "rule_title",
                    "matched_fields",
                    "indicator_count",
                }
                serialized_ev = json.dumps(
                    {
                        "evidence": reloaded.evidence,
                        "matched_indicators": reloaded.matched_indicators,
                        "explanation": reloaded.explanation,
                    }
                )
                assert "day38-secret-tok-999" not in serialized_ev

                assert isinstance(reloaded.feature_snapshot, dict)
                assert set(reloaded.feature_snapshot.keys()) == {
                    "categorical",
                    "network",
                    "process",
                    "file",
                    "dns",
                    "temporal",
                }

                # Serialized DTO matches Shreyash TypeScript DetectionResult contract & Day 28 bridge
                dto: DetectionResult = to_detection_result_dto(reloaded)
                wire_json = json.loads(json.dumps(dto.model_dump()))
                assert set(wire_json.keys()) >= {
                    "detection_id",
                    "created_at",
                    "source_event_id",
                    "source_event_ref",
                    "detector_type",
                    "detector_id",
                    "detector_version",
                    "severity",
                    "confidence",
                    "matched_indicators",
                    "evidence",
                    "mitre_tactics",
                    "mitre_techniques",
                    "explanation",
                    "explanation_data",
                    "rule_metadata",
                    "raw_score",
                    "feature_snapshot",
                }
                assert wire_json["detector_type"] == DetectorTypeEnum.RULE_SIGMA.value
                cand = sigma_result_to_detection_candidate(dto, norm_row)
                assert cand.rule_id == dto.detector_id[:64]
                assert cand.rule_name == wire_json["rule_metadata"]["title"]
        finally:
            await eng.dispose()
            await _cleanup()

    asyncio.run(_run())


def test_day38_http_unresolved_week6_endpoints_remain_deferred() -> None:
    """Confirm existing FastAPI router exposes Day 28 routes without speculative Week 6 routes."""
    client = TestClient(app)
    rules_resp = client.get("/api/v1/detections/rules")
    assert rules_resp.status_code == 200
    assert all(
        item.get("rule_type") in ("single_event", "time_window")
        for item in rules_resp.json().get("items", [])
    )

    # Standalone EventFeatures HTTP routes remain deferred (available via DetectionResult.feature_snapshot)
    missing_route = client.get("/api/v1/events/features")
    assert missing_route.status_code == 404
    missing_det_features = client.get("/api/v1/detections/features")
    assert missing_det_features.status_code in (404, 422)
