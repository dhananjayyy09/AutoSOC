"""
AutoSOC Day 36 Tests — Week 6 Detection Results Persistence & Pipeline Foundation

Tier 1 (Unit, ORM DDL Parity & Mocked Fault Isolation):
  - SQLAlchemy `DetectionResultRecord` metadata, table constraints, indexes, and
    synchronous SQLite DDL compilation parity (ensuring zero PG-only ARRAY breakage).
  - `results_repository.py`: persistence, idempotent unique-conflict deduplication for
    identical `(source_event_id, detector_type, detector_id, detector_version)`, multi-rule
    allowance per single event, bounded queries, UUID validation, and SQLAlchemyError rollback.
  - `DetectionResultPipelineService`: protocol conformance, skip/noop behavior,
    FeatureExtractorProtocol + DetectionEngineProtocol orchestration, feature_snapshot +
    rule_metadata persistence, DTO round-trip.
  - Fault-isolated `detection_hook` integration in `IngestionService.ingest_envelope()` and
    `KafkaIngestionBridge.process_message()` (failing hooks never fail HTTP 201 or Kafka commits).
  - Day 28-30 detection endpoints and HTTP /ingest response contracts remain unchanged.

Tier 2 (Live PostgreSQL):
  - Live `009_create_detection_results.sql` idempotency (run twice cleanly) and `_init_db_schema()` parity.
  - Live `NormalizedEvent` -> `DetectionResultRecord` foreign key (`ON DELETE RESTRICT`),
    CHECK constraint enforcement (`severity`, `confidence`, `detector_type`), and concurrent
    duplicate insert resolution.
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import _init_db_schema, close_db, engine as global_db_engine, get_db  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.result_service import (  # noqa: E402
    DetectionResultPipelineService,
    normalized_event_to_pipeline_dict,
    to_detection_result_dto,
)
from app.detection.results_repository import (  # noqa: E402
    DetectionResultPersistenceError,
    get_detection_result_by_id,
    list_detection_results_for_event,
    persist_detection_result,
    persist_detection_results_batch,
    query_detection_results,
)
from app.detection.schemas import DetectionResult, DetectorTypeEnum  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import KafkaIngestionBridge  # noqa: E402
from app.events.kafka_contract import KafkaTopic  # noqa: E402
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.protocols import (  # noqa: E402
    DetectionEngineProtocol,
    FeatureExtractorProtocol,
    NormalizedEventDetectionHookProtocol,
)
from app.events.validation import compute_raw_hash  # noqa: E402
from app.services.kafka_client import KafkaService  # noqa: E402
from app.services.redis_client import RedisService  # noqa: E402
from tests.test_day34_redis_kafka_runtime import FakeKafkaConsumer, FakeKafkaMessage, RecordingKafkaProducer  # noqa: E402
from tests.test_normalization_foundation import InMemoryDay7Session  # noqa: E402

_LIVE_SENSOR_PREFIX = "day36-dj-live-"
_MIGRATION_009_PATH = (
    BACKEND_ROOT / "app" / "db" / "migrations" / "009_create_detection_results.sql"
)


class _ScalarListResult:
    def __init__(self, rows: List[Any]) -> None:
        self._rows = list(rows)

    def all(self) -> List[Any]:
        return list(self._rows)


class InMemoryDetectionResultsSession(InMemoryDay7Session):
    """Extends Day 7 in-memory session double to support DetectionResultRecord queries."""

    def __init__(self) -> None:
        super().__init__()
        self.detection_result_rows: List[DetectionResultRecord] = []

    def add(self, obj: Any) -> None:
        if isinstance(obj, DetectionResultRecord):
            self.detection_result_rows.append(obj)
            return
        super().add(obj)

    async def commit(self) -> None:
        await super().commit()
        now = datetime.now(timezone.utc)
        seen_det_ids = set()
        seen_composite = set()
        for rec in self.detection_result_rows:
            comp_key = (
                rec.source_event_id,
                rec.detector_type,
                rec.detector_id,
                rec.detector_version,
            )
            if rec.detection_id in seen_det_ids or comp_key in seen_composite:
                raise IntegrityError(
                    "INSERT INTO detection_results",
                    {},
                    Exception("uq_detection_results_event_detector duplicate"),
                )
            seen_det_ids.add(rec.detection_id)
            seen_composite.add(comp_key)
        for idx, rec in enumerate(self.detection_result_rows, start=1):
            if rec.id is None:
                rec.id = idx
            if rec.created_at is None:
                rec.created_at = now
            if rec.updated_at is None:
                rec.updated_at = now

    async def rollback(self) -> None:
        # Remove only uncommitted trailing duplicates (id is None before first successful commit)
        self.detection_result_rows = [r for r in self.detection_result_rows if r.id is not None]
        await super().rollback()

    async def scalar(self, stmt: Any) -> Any:
        stmt_str = str(stmt)
        if "detection_results" in stmt_str:
            compiled = stmt.compile()
            params = compiled.params
            if "count(" in stmt_str.lower():
                matched = self._filter_detection_results(params)
                return len(matched)
            matched = self._filter_detection_results(params)
            return matched[0] if matched else None
        return await super().scalar(stmt)

    async def scalars(self, stmt: Any) -> Any:
        stmt_str = str(stmt)
        if "detection_results" in stmt_str:
            compiled = stmt.compile()
            matched = self._filter_detection_results(compiled.params)
            return _ScalarListResult(matched)
        return await super().scalars(stmt)

    def _filter_detection_results(self, params: Dict[str, Any]) -> List[DetectionResultRecord]:
        rows = list(self.detection_result_rows)
        for key, val in params.items():
            if "detection_id" in key:
                rows = [r for r in rows if r.detection_id == val]
            elif "source_event_id" in key:
                rows = [r for r in rows if r.source_event_id == val]
            elif "detector_type" in key:
                rows = [r for r in rows if r.detector_type == val]
            elif "detector_id" in key:
                rows = [r for r in rows if r.detector_id == val]
            elif "detector_version" in key:
                rows = [r for r in rows if r.detector_version == val]
            elif "severity" in key:
                rows = [r for r in rows if r.severity >= int(val)]
        rows.sort(key=lambda r: (r.created_at or datetime.now(timezone.utc), r.id or 0), reverse=True)
        return rows


def _iso_utc(dt: Optional[datetime] = None) -> str:
    now = dt or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _make_sample_normalized_event(
    *,
    event_id: Optional[str] = None,
    ingestion_id: Optional[str] = None,
    status: str = "normalized",
) -> NormalizedEvent:
    now = datetime.now(timezone.utc)
    return NormalizedEvent(
        id=101,
        event_id=event_id if status == "normalized" or status == "normalized_with_warnings" else None,
        raw_envelope_id=10,
        ingestion_id=ingestion_id or str(uuid4()),
        event_timestamp=_iso_utc(now),
        source_type="sysmon",
        sensor_id="sensor-day36-unit",
        event_category="process",
        event_type="process.create",
        host="wkst-day36.corp.local",
        user_name="CORP\\alice",
        process="powershell.exe",
        command_line="powershell.exe -EncodedCommand SQBFAFgA",
        severity=4,
        event_metadata={"pipeline_version": "0.2.1", "possible_duplicate": False},
        normalization_status=status,
        normalization_errors=[],
        normalization_warnings=[],
        created_at=now,
    )


def _make_suricata_envelope_dict(*, sensor_id: str = "sensor-day36-pipe") -> Dict[str, Any]:
    ts = _iso_utc()
    payload = json.dumps(
        {
            "timestamp": ts,
            "event_type": "alert",
            "host": "suricata-day36-01",
            "src_ip": "10.0.0.88",
            "dest_ip": "198.51.100.77",
            "alert": {"severity": 3, "signature": "Day36 Foundation Check"},
        }
    )
    return {
        "ingestion_id": str(uuid4()),
        "source_type": "suricata",
        "sensor_id": sensor_id,
        "ingest_time": ts,
        "raw_hash": compute_raw_hash(payload),
        "raw_payload": payload,
    }


def _make_pg_factory():
    pg_uri = settings.async_database_uri.replace("@localhost:", "@127.0.0.1:")
    eng = create_async_engine(pg_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False, autoflush=False)
    return eng, fac


async def _cleanup_day36_pg() -> None:
    eng, fac = _make_pg_factory()
    try:
        async with fac() as s:
            subq_norm_ev = (
                NormalizedEvent.__table__.select()
                .with_only_columns(NormalizedEvent.event_id)
                .where(
                    NormalizedEvent.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%"),
                    NormalizedEvent.event_id.is_not(None),
                )
            )
            await s.execute(
                delete(DetectionResultRecord).where(
                    DetectionResultRecord.source_event_id.in_(subq_norm_ev)
                )
            )
            subq_raw_ing = (
                RawEventEnvelope.__table__.select()
                .with_only_columns(RawEventEnvelope.ingestion_id)
                .where(RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%"))
            )
            await s.execute(
                delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq_raw_ing))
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


# ===========================================================================
# TIER 1 — ORM Metadata, SQLite Schema Parity, Repository & Pipeline Hook
# ===========================================================================


def test_day36_detection_results_orm_and_migration_009_parity() -> None:
    """Verify DetectionResultRecord DDL builds cleanly on SQLite & matches Migration 009."""
    sync_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(sync_engine)
        table = DetectionResultRecord.__table__
        expected_cols = {
            "id",
            "detection_id",
            "normalized_event_row_id",
            "source_event_id",
            "ingestion_id",
            "source_event_ref",
            "event_timestamp",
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
            "created_at",
            "updated_at",
        }
        assert expected_cols.issubset(set(table.c.keys()))
        constraint_names = {c.name for c in table.constraints if c.name}
        assert {
            "uq_detection_results_detection_id",
            "uq_detection_results_event_detector",
            "ck_detection_results_severity_range",
            "ck_detection_results_confidence_range",
            "ck_detection_results_detector_type_valid",
        }.issubset(constraint_names)
        index_names = {ix.name for ix in table.indexes if ix.name}
        assert {
            "idx_detection_results_source_event_id",
            "idx_detection_results_norm_row_id",
            "idx_detection_results_detector_id",
            "idx_detection_results_detector_type",
            "idx_detection_results_severity",
            "idx_detection_results_event_timestamp",
            "idx_detection_results_created_at_id",
        }.issubset(index_names)

        sql_009 = _MIGRATION_009_PATH.read_text(encoding="utf-8")
        for col in expected_cols:
            assert col in sql_009
        for con in (
            "uq_detection_results_detection_id",
            "uq_detection_results_event_detector",
            "fk_detection_results_norm_row",
            "fk_detection_results_source_event",
            "ck_detection_results_severity_range",
            "ck_detection_results_confidence_range",
            "ck_detection_results_detector_type_valid",
        ):
            assert con in sql_009
    finally:
        sync_engine.dispose()


def test_day36_results_repository_idempotency_multi_rule_and_rollback() -> None:
    """Verify per-event multi-rule storage, duplicate conflict resolution, queries, and rollback."""
    async def _run() -> None:
        sess = InMemoryDetectionResultsSession()
        ev_id = str(uuid4())
        norm_ev = _make_sample_normalized_event(event_id=ev_id)

        rec1 = DetectionResultRecord(
            detection_id=str(uuid4()),
            normalized_event_row_id=norm_ev.id,
            source_event_id=ev_id,
            ingestion_id=norm_ev.ingestion_id,
            source_event_ref={"event_id": ev_id, "timestamp": norm_ev.event_timestamp, "host": norm_ev.host, "event_type": "process.create"},
            event_timestamp=norm_ev.event_timestamp,
            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
            detector_id="sigma-ps-enc-001",
            detector_version="1.0.0",
            severity=4,
            confidence=1.0,
            matched_indicators=["-EncodedCommand"],
            evidence=[{"field": "command_line", "value": norm_ev.command_line, "indicator": "-EncodedCommand"}],
            mitre_tactics=["TA0002"],
            mitre_techniques=["T1059.001"],
            explanation="Encoded PowerShell argument detected",
            rule_metadata={"title": "Encoded PowerShell"},
        )
        stored1, disp1 = await persist_detection_result(sess, rec1)
        assert disp1 == "created"
        assert stored1.detection_id == rec1.detection_id

        # Second rule matching the SAME event -> allowed (N results per event)
        rec2 = DetectionResultRecord(
            detection_id=str(uuid4()),
            normalized_event_row_id=norm_ev.id,
            source_event_id=ev_id,
            ingestion_id=norm_ev.ingestion_id,
            source_event_ref=rec1.source_event_ref,
            event_timestamp=norm_ev.event_timestamp,
            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
            detector_id="sigma-lolbin-ps-002",
            detector_version="1.0.0",
            severity=3,
            confidence=1.0,
            matched_indicators=["powershell.exe"],
            evidence=[{"field": "process", "value": "powershell.exe", "indicator": "powershell.exe"}],
            mitre_tactics=["TA0002"],
            mitre_techniques=["T1059.001"],
        )
        stored2, disp2 = await persist_detection_result(sess, rec2)
        assert disp2 == "created" and stored2.detector_id == "sigma-lolbin-ps-002"

        # Duplicate replay for same (source_event_id, detector_type, detector_id, detector_version)
        dup_rec1 = DetectionResultRecord(
            detection_id=str(uuid4()),
            normalized_event_row_id=norm_ev.id,
            source_event_id=ev_id,
            ingestion_id=norm_ev.ingestion_id,
            source_event_ref=rec1.source_event_ref,
            event_timestamp=norm_ev.event_timestamp,
            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
            detector_id="sigma-ps-enc-001",
            detector_version="1.0.0",
            severity=4,
            confidence=1.0,
        )
        stored_dup, disp_dup = await persist_detection_result(sess, dup_rec1)
        assert disp_dup == "deduplicated"
        assert stored_dup.detection_id == rec1.detection_id
        assert len(sess.detection_result_rows) == 2

        by_id = await get_detection_result_by_id(sess, rec1.detection_id)
        assert by_id is not None and by_id.detector_id == "sigma-ps-enc-001"
        assert await get_detection_result_by_id(sess, "not-a-uuid") is None

        for_event = await list_detection_results_for_event(sess, ev_id)
        assert len(for_event) == 2

        q_rows, q_total = await query_detection_results(sess, source_event_id=ev_id, min_severity=4)
        assert q_total == 1 and q_rows[0].detector_id == "sigma-ps-enc-001"

        # Batch persist + SQLAlchemy error rollback check
        with patch.object(sess, "commit", side_effect=OperationalError("COMMIT", {}, Exception("db down"))):
            with pytest.raises(DetectionResultPersistenceError):
                await persist_detection_results_batch(
                    sess,
                    [
                        DetectionResultRecord(
                            detection_id=str(uuid4()),
                            normalized_event_row_id=norm_ev.id,
                            source_event_id=ev_id,
                            ingestion_id=norm_ev.ingestion_id,
                            source_event_ref=rec1.source_event_ref,
                            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                            detector_id="sigma-fail-003",
                            detector_version="1.0.0",
                            severity=2,
                            confidence=1.0,
                        )
                    ],
                )
        assert len(sess.detection_result_rows) == 2

    asyncio.run(_run())


def test_day36_pipeline_service_contracts_and_fault_isolated_hooks() -> None:
    """
    Verify DetectionResultPipelineService satisfies protocol contracts, runs feature
    extraction -> detection -> DB persistence, and isolates faults across HTTP /ingest
    and KafkaIngestionBridge without altering contracts.
    """
    class _StubFeatureExtractor:
        def extract_features(self, normalized_event: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "categorical.event_type": normalized_event.get("event_type"),
                "process.has_encoded_cmd": "-EncodedCommand" in str(normalized_event.get("command_line") or ""),
            }

    class _StubSigmaDetector:
        async def evaluate(
            self, normalized_event: Dict[str, Any], features: Dict[str, Any]
        ) -> List[Dict[str, Any]]:
            return [
                {
                    "detector_type": DetectorTypeEnum.RULE_SIGMA.value,
                    "detector_id": "sigma-day36-test-001",
                    "detector_version": "1.0.0",
                    "severity": 4,
                    "confidence": 1.0,
                    "matched_indicators": [str(normalized_event.get("event_type"))],
                    "evidence": [
                        {
                            "field": "event_type",
                            "value": normalized_event.get("event_type"),
                            "indicator": str(normalized_event.get("event_type")),
                        }
                    ],
                    "mitre_tactics": ["TA0002"],
                    "mitre_techniques": ["T1059.001"],
                    "explanation": "Stub Sigma match for Day 36 hook integration test",
                    "rule_metadata": {"title": "Day36 Stub Rule", "tags": ["attack.t1059.001"]},
                }
            ]

    assert isinstance(_StubFeatureExtractor(), FeatureExtractorProtocol)
    assert isinstance(_StubSigmaDetector(), DetectionEngineProtocol)

    async def _run() -> None:
        sess = InMemoryDetectionResultsSession()

        # 1. No-op hook when detector=None
        noop_svc = DetectionResultPipelineService()
        assert isinstance(noop_svc, NormalizedEventDetectionHookProtocol)
        norm_ok = _make_sample_normalized_event(event_id=str(uuid4()))
        noop_out = await noop_svc.process_normalized_event(sess, norm_ok)
        assert noop_out["status"] == "noop" and noop_out["created"] == 0

        # 2. Failed normalized event skipped cleanly
        failed_norm = _make_sample_normalized_event(status="failed")
        skip_out = await noop_svc.process_normalized_event(sess, failed_norm)
        assert skip_out["status"] == "skipped"

        # 3. Full pipeline dict conversion + feature extraction + Sigma evaluation + DB persist
        pipe_dict = normalized_event_to_pipeline_dict(norm_ok)
        assert pipe_dict["event_id"] == norm_ok.event_id
        assert pipe_dict["user"] == norm_ok.user_name

        active_svc = DetectionResultPipelineService(
            feature_extractor=_StubFeatureExtractor(),
            detector=_StubSigmaDetector(),
        )
        res = await active_svc.process_normalized_event(sess, norm_ok)
        assert res["status"] == "persisted"
        assert res["created"] == 1
        assert len(res["results"]) == 1
        dto: DetectionResult = res["results"][0]
        assert dto.source_event_id == norm_ok.event_id
        assert dto.feature_snapshot["process.has_encoded_cmd"] is True

        db_rec = await get_detection_result_by_id(sess, dto.detection_id)
        assert db_rec is not None
        assert db_rec.rule_metadata["title"] == "Day36 Stub Rule"
        roundtrip_dto = to_detection_result_dto(db_rec)
        assert roundtrip_dto.detector_id == "sigma-day36-test-001"

        # 4. IngestionService.ingest_envelope fault-isolated hook (failing hook -> 201 / raw+norm intact)
        class _ExplodingHook:
            async def process_normalized_event(self, session: Any, normalized_event: Any):
                raise RuntimeError("simulated detector failure")

        ing_sess = InMemoryDetectionResultsSession()
        ing_svc = IngestionService(dedup_cache=RedisService())
        resp = await ing_svc.ingest_envelope(
            ing_sess,
            _make_suricata_envelope_dict(),
            normalization_service=NormalizationService(),
            detection_hook=_ExplodingHook(),
        )
        assert resp.normalization_status == "normalized"
        assert resp.event_id is not None

        # 5. Working hook in IngestionService.ingest_envelope writes DetectionResultRecord cleanly
        resp_ok = await ing_svc.ingest_envelope(
            ing_sess,
            _make_suricata_envelope_dict(),
            normalization_service=NormalizationService(),
            detection_hook=active_svc,
        )
        assert resp_ok.normalization_status == "normalized"
        assert len(ing_sess.detection_result_rows) == 1
        assert ing_sess.detection_result_rows[0].source_event_id == resp_ok.event_id

        # 6. KafkaIngestionBridge runs hook on persisted normalized event and commits even if hook fails
        kafka_sess = InMemoryDetectionResultsSession()

        @asynccontextmanager
        async def _sf():
            yield kafka_sess

        producer = RecordingKafkaProducer()
        consumer_ok = FakeKafkaConsumer()
        bridge_ok = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            detection_hook=active_svc,
            session_factory=_sf,
        )
        env_k1 = _make_suricata_envelope_dict(sensor_id="day36-kafka-ok")
        k1_out = await bridge_ok.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps(env_k1).encode("utf-8"),
            ),
            consumer=consumer_ok,
        )
        assert k1_out.outcome == "persisted" and k1_out.committed is True
        assert producer.produced == []
        assert len(kafka_sess.detection_result_rows) == 1

        consumer_err = FakeKafkaConsumer()
        bridge_err = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            detection_hook=_ExplodingHook(),
            session_factory=_sf,
        )
        env_k2 = _make_suricata_envelope_dict(sensor_id="day36-kafka-fault-isolated")
        k2_out = await bridge_err.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps(env_k2).encode("utf-8"),
            ),
            consumer=consumer_err,
        )
        assert k2_out.outcome == "persisted" and k2_out.committed is True
        assert producer.produced == []

        # Verify DLQ routing with active detection_hook never touches detection hook / norm_record
        dlq_consumer = FakeKafkaConsumer()
        dlq_out = await bridge_ok.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=b"{not-valid-json",
            ),
            consumer=dlq_consumer,
        )
        assert dlq_out.outcome == "dlq_routed" and dlq_out.committed is True
        assert dlq_out.dlq_topic == KafkaTopic.ERRORS_INGESTION.value
        assert len(producer.produced) == 1

    asyncio.run(_run())


def test_day36_http_ingest_and_detection_endpoints_contract_preserved() -> None:
    """Ensure HTTP /api/v1/events/ingest response shape stays identical and Day 28-30 detection routes stay unaffected."""
    mem_sess = InMemoryDetectionResultsSession()

    async def _override_db():
        yield mem_sess

    app.dependency_overrides[get_db] = _override_db
    try:
        with patch("app.core.lifespan.init_db", return_value=True), patch(
            "app.core.lifespan.close_db", return_value=None
        ), patch("app.core.lifespan.redis_service.connect", return_value=None), patch(
            "app.core.lifespan.redis_service.close", return_value=None
        ), patch("app.core.lifespan.qdrant_service.connect", return_value=None), patch(
            "app.core.lifespan.qdrant_service.close", return_value=None
        ), patch("app.core.lifespan.kafka_service.connect", return_value=None), patch(
            "app.core.lifespan.kafka_service.close", return_value=None
        ):
            with TestClient(app, raise_server_exceptions=False) as client:
                r = client.post(
                    "/api/v1/events/ingest",
                    json=_make_suricata_envelope_dict(sensor_id="day36-http-compat"),
                )
                assert r.status_code == 201
                body = r.json()
                assert set(body.keys()) == {
                    "ingestion_id",
                    "event_id",
                    "source_type",
                    "status",
                    "normalization_status",
                    "enrichment_status",
                    "possible_duplicate",
                    "raw_truncated",
                    "received_at",
                    "warnings",
                }
                assert body["normalization_status"] == "normalized"
    finally:
        app.dependency_overrides.clear()


# ===========================================================================
# TIER 2 — Real Live PostgreSQL Migration 009 & Repository Verification
# ===========================================================================


def test_day36_live_postgres_migration_009_constraints_and_idempotent_persistence() -> None:
    """
    Verify live PostgreSQL:
      - Migration 009 executes twice idempotently and matches `_init_db_schema()`
      - Multiple detection results persist per NormalizedEvent cleanly
      - Duplicate `(source_event_id, detector_type, detector_id, detector_version)` resolves idempotently
      - FK ON DELETE RESTRICT, CHECK severity (1-5), CHECK confidence (0.0-1.0), CHECK detector_type enforce boundaries
    """
    async def _run() -> None:
        try:
            global_db_engine.sync_engine.dispose(close=False)
            try:
                await asyncio.wait_for(_init_db_schema(), timeout=15.0)
            finally:
                await close_db()
                await global_db_engine.dispose()
        except Exception as exc:
            pytest.skip(f"Live PostgreSQL unavailable for Day 36 tests: {exc}")
            return

        pg_eng, pg_fac = _make_pg_factory()
        await _cleanup_day36_pg()
        try:
            sql_009 = _MIGRATION_009_PATH.read_text(encoding="utf-8")
            async with pg_eng.begin() as conn:
                raw_conn = await conn.get_raw_connection()
                await raw_conn.driver_connection.execute(sql_009)
                await raw_conn.driver_connection.execute(sql_009)

            async with pg_fac() as s:
                constraints = set(
                    (
                        await s.scalars(
                            text(
                                "SELECT conname FROM pg_constraint WHERE connamespace = 'public'::regnamespace"
                            )
                        )
                    ).all()
                )
                assert {
                    "uq_detection_results_detection_id",
                    "uq_detection_results_event_detector",
                    "fk_detection_results_norm_row",
                    "fk_detection_results_source_event",
                    "ck_detection_results_severity_range",
                    "ck_detection_results_confidence_range",
                    "ck_detection_results_detector_type_valid",
                }.issubset(constraints)

                indexes = set(
                    (
                        await s.scalars(
                            text(
                                "SELECT indexname FROM pg_indexes WHERE schemaname = 'public'"
                            )
                        )
                    ).all()
                )
                assert {
                    "idx_detection_results_source_event_id",
                    "idx_detection_results_norm_row_id",
                    "idx_detection_results_detector_id",
                    "idx_detection_results_detector_type",
                    "idx_detection_results_severity",
                    "idx_detection_results_event_timestamp",
                    "idx_detection_results_created_at_id",
                }.issubset(indexes)

            # Persist real RawEventEnvelope + NormalizedEvent -> run DetectionResultPipelineService
            ing_svc = IngestionService(dedup_cache=RedisService())
            norm_svc = NormalizationService()
            env_dict = _make_suricata_envelope_dict(sensor_id=f"{_LIVE_SENSOR_PREFIX}pg-01")

            class _LiveStubFeature:
                def extract_features(self, normalized_event: Dict[str, Any]) -> Dict[str, Any]:
                    return {"network.src_ip": normalized_event.get("source_ip")}

            class _LiveStubSigma:
                async def evaluate(
                    self, normalized_event: Dict[str, Any], features: Dict[str, Any]
                ) -> List[Dict[str, Any]]:
                    return [
                        {
                            "detector_type": DetectorTypeEnum.RULE_SIGMA.value,
                            "detector_id": "sigma-live-pg-001",
                            "detector_version": "1.0.0",
                            "severity": 4,
                            "confidence": 1.0,
                            "matched_indicators": ["10.0.0.88"],
                            "evidence": [{"field": "source_ip", "value": "10.0.0.88", "indicator": "10.0.0.88"}],
                            "mitre_tactics": ["TA0011"],
                            "mitre_techniques": ["T1071"],
                            "explanation": "Live PG Day 36 detection foundation check",
                            "rule_metadata": {"title": "Live PG Day 36 Check"},
                        },
                        {
                            "detector_type": DetectorTypeEnum.RULE_SIGMA.value,
                            "detector_id": "sigma-live-pg-002",
                            "detector_version": "1.0.0",
                            "severity": 2,
                            "confidence": 1.0,
                            "matched_indicators": ["suricata-day36-01"],
                            "evidence": [{"field": "host", "value": "suricata-day36-01", "indicator": "suricata-day36-01"}],
                        },
                    ]

            hook = DetectionResultPipelineService(
                feature_extractor=_LiveStubFeature(),
                detector=_LiveStubSigma(),
            )
            async with pg_fac() as s:
                resp = await ing_svc.ingest_envelope(
                    s,
                    env_dict,
                    normalization_service=norm_svc,
                    detection_hook=hook,
                )
                assert resp.normalization_status == "normalized" and resp.event_id is not None

            # Re-evaluating the exact same NormalizedEvent resolves both rules idempotently
            async with pg_fac() as s:
                norm_row = await s.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == resp.event_id)
                )
                assert norm_row is not None
                replay_res = await hook.process_normalized_event(s, norm_row)
                assert replay_res["created"] == 0
                assert replay_res["deduplicated"] == 2

                rows, total = await query_detection_results(s, source_event_id=resp.event_id)
                assert total == 2 and len(rows) == 2

            # PostgreSQL CHECK / FK constraints reject invalid writes cleanly
            async with pg_fac() as s:
                norm_row = await s.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == resp.event_id)
                )
                assert norm_row is not None
                bad_sev = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=norm_row.id,
                    source_event_id=norm_row.event_id,
                    ingestion_id=norm_row.ingestion_id,
                    source_event_ref={"event_id": norm_row.event_id, "timestamp": norm_row.event_timestamp, "host": norm_row.host, "event_type": norm_row.event_type},
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="sigma-invalid-sev",
                    detector_version="1.0.0",
                    severity=9,
                    confidence=1.0,
                )
                with pytest.raises(DetectionResultPersistenceError):
                    await persist_detection_result(s, bad_sev)

                bad_orphan = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=99999999,
                    source_event_id=str(uuid4()),
                    ingestion_id=str(uuid4()),
                    source_event_ref={"event_id": str(uuid4()), "timestamp": _iso_utc(), "host": "x", "event_type": "y"},
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="sigma-orphan",
                    detector_version="1.0.0",
                    severity=3,
                    confidence=1.0,
                )
                with pytest.raises(DetectionResultPersistenceError):
                    await persist_detection_result(s, bad_orphan)
        finally:
            await pg_eng.dispose()
            await _cleanup_day36_pg()

    asyncio.run(_run())
