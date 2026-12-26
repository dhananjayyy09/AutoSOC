"""
AutoSOC Day 35 Verification Tests — Final Week 5 Convergence, Parsing & Infrastructure Sign-Off

Combines DJ (infrastructure, Kafka/DLQ, Redis dedup, PostgreSQL migrations, /health & /ready)
and Pranjal (parser/normalizer matrix, unsupported isolation, bounds/redaction, live DB round-trips,
failure-isolation compatibility, and Week 6 EventFeatures readiness) suites.
"""

import asyncio
import time
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch
from uuid import uuid4

from confluent_kafka import TopicPartition
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import verify as infra_verify  # noqa: E402
from main import app, create_app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.db.session import (  # noqa: E402
    _init_db_schema,
    close_db,
    engine as global_db_engine,
    get_db,
)
app_db_engine = global_db_engine

from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import (  # noqa: E402
    KafkaIngestionBridge,
    RAW_INGESTION_TOPICS,
    kafka_ingestion_bridge,
)
from app.events.kafka_contract import (  # noqa: E402
    FailureDisposition,
    KafkaCorrelationMetadata,
    KafkaTopic,
    PipelineFailureStage,
    RAW_SOURCE_TOPIC_MAP,
    RawKafkaMessageContract,
    build_kafka_message_key,
    resolve_failure_route,
    resolve_raw_topic,
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer, PIPELINE_VERSION  # noqa: E402
from app.events.parser import (  # noqa: E402
    SUPPORTED_PARSER_SOURCES,
    SUPPORTED_WINDOWS_AUTH_EVENT_IDS,
    SUPPORTED_ZEEK_TSV_PATHS,
    DeterministicSourceParser,
)
from app.events.protocols import (  # noqa: E402
    EventNormalizerProtocol,
    EventValidatorProtocol,
    SourceParserProtocol,
)
from app.events.repository import EventPersistenceError  # noqa: E402
from app.events.schemas import (  # noqa: E402
    CategoricalFeatures,
    DnsFeatures,
    EventCategoryEnum,
    EventFeatures,
    FileFeatures,
    IngestionEnvelope,
    NetworkFeatures,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    ProcessFeatures,
    ProtocolEnum,
    SourceTypeEnum,
    TemporalFeatures,
)
from app.events.validation import (  # noqa: E402
    MAX_METADATA_DEPTH,
    MAX_RAW_PAYLOAD_BYTES,
    IngestionDisposition,
    SemanticEventValidator,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_event_metadata,
    validate_ingestion_envelope,
    validate_normalized_event_semantics,
)
from app.services.kafka_client import KafkaService, kafka_service  # noqa: E402
from app.services.redis_client import (  # noqa: E402
    RedisService,
    build_raw_hash_dedup_key,
    redis_service,
)
from tests.test_day34_redis_kafka_runtime import (  # noqa: E402
    FakeKafkaConsumer,
    FakeKafkaMessage,
    RecordingKafkaProducer,
    _make_memory_session_factory,
)

# ===========================================================================
# PART I — DJ Infrastructure, Kafka/DLQ, Redis, PostgreSQL & Readiness Suite
# ===========================================================================

_LIVE_SENSOR_PREFIX = "day35-dj-live-"


def _iso_utc(dt: Optional[datetime] = None) -> str:
    now = dt or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _make_pg_factory():
    pg_uri = settings.async_database_uri.replace("@localhost:", "@127.0.0.1:")
    eng = create_async_engine(pg_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False, autoflush=False)
    return eng, fac


async def _cleanup_dj_day35_pg() -> None:
    eng, fac = _make_pg_factory()
    try:
        async with fac() as s:
            subq = (
                RawEventEnvelope.__table__.select()
                .with_only_columns(RawEventEnvelope.ingestion_id)
                .where(RawEventEnvelope.sensor_id.like(f"{_LIVE_SENSOR_PREFIX}%"))
            )
            await s.execute(delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq)))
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


def _make_dj_envelope(
    *,
    source_type: str,
    raw_payload: str,
    sensor_suffix: str,
    ingestion_id: Optional[str] = None,
    ingest_time: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": source_type,
        "sensor_id": f"{_LIVE_SENSOR_PREFIX}{sensor_suffix}",
        "ingest_time": ingest_time or _iso_utc(),
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


def _make_raw_contract(envelope_dict: Dict[str, Any]) -> RawKafkaMessageContract:
    env = IngestionEnvelope(**envelope_dict)
    topic = RAW_SOURCE_TOPIC_MAP.get(env.source_type, KafkaTopic.UNSUPPORTED)
    return RawKafkaMessageContract(
        topic=topic,
        partition_key=build_kafka_message_key(
            sensor_id=env.sensor_id,
            source_type=env.source_type.value,
            raw_hash=env.raw_hash,
            ingestion_id=env.ingestion_id,
        ),
        envelope=env,
        correlation=KafkaCorrelationMetadata(
            correlation_id=f"day35{uuid4().hex[:14]}",
            ingestion_id=env.ingestion_id,
            source_type=env.source_type.value,
            sensor_id=env.sensor_id,
            raw_hash=env.raw_hash,
            ingest_time=env.ingest_time,
            pipeline_stage=PipelineFailureStage.INGESTION,
        ),
    )


async def _subscribe_at_latest(
    consumer: Any,
    topics: List[str],
    *,
    deadline_seconds: float = 15.0,
    per_call_timeout_seconds: float = 5.0,
) -> None:
    """Subscribe a Kafka consumer at `latest` and wait until partition assignment settles with bounded timeouts."""
    deadline = time.monotonic() + max(0.1, float(deadline_seconds))
    await asyncio.wait_for(
        asyncio.to_thread(consumer.subscribe, list(topics)),
        timeout=max(0.1, float(per_call_timeout_seconds)),
    )
    expected = set(topics)
    for _ in range(30):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        call_timeout = max(0.1, min(float(per_call_timeout_seconds), remaining))
        try:
            await asyncio.wait_for(asyncio.to_thread(consumer.poll, 0.25), timeout=call_timeout)
            assigned = await asyncio.wait_for(asyncio.to_thread(consumer.assignment), timeout=call_timeout)
        except asyncio.TimeoutError:
            break
        if expected.issubset({tp.topic for tp in assigned}):
            # One extra bounded poll ensures initial latest-offset positioning finishes
            try:
                await asyncio.wait_for(asyncio.to_thread(consumer.poll, 0.1), timeout=call_timeout)
            except asyncio.TimeoutError:
                pass
            return
    raise AssertionError(f"Timed out waiting for Kafka partition assignment on {topics}")


async def _ensure_live_schema_or_skip() -> None:
    try:
        global_db_engine.sync_engine.dispose(close=False)
        try:
            await asyncio.wait_for(_init_db_schema(), timeout=15.0)
        finally:
            await close_db()
            await global_db_engine.dispose()
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 35 tests: {exc}")


# ===========================================================================
# 1. Section 2E — Live Infrastructure, verify.py, /health, /ready & Lifespan
# ===========================================================================


def test_day35_live_infra_health_ready_verify_and_lifespan_cycles() -> None:
    """
    Verify live PostgreSQL, Redis, Qdrant, Kafka via backend/verify.py and FastAPI
    /health + /ready across repeated start/stop lifespan cycles with zero leaked clients.
    """
    async def _check_verify_script() -> int:
        return await infra_verify.main()

    verify_rc = asyncio.run(_check_verify_script())
    if verify_rc != 0:
        pytest.skip("One or more local Day 35 containers unavailable for live verify.py check")

    # Exercise two clean FastAPI start/stop lifespan cycles against live infra
    with patch.object(settings, "POSTGRES_SERVER", "127.0.0.1"), patch.object(
        settings, "REDIS_HOST", "127.0.0.1"
    ), patch.object(settings, "KAFKA_BROKERS", "127.0.0.1:9092"):
        for _ in range(2):
            app = create_app()
            with TestClient(app, raise_server_exceptions=False) as client:
                r_health = client.get("/health")
                assert r_health.status_code == 200
                assert r_health.json()["status"] == "ok"

                r_ready = client.get("/ready")
                assert r_ready.status_code == 200
                ready_body = r_ready.json()
                assert ready_body == {
                    "status": "ok",
                    "postgres": True,
                    "redis": True,
                    "qdrant": True,
                    "kafka": True,
                }
            assert kafka_ingestion_bridge.is_running is False
            assert kafka_service.admin is None
            assert kafka_service.producer is None
            assert redis_service.client is None

        # Degraded readiness check returns 503 cleanly without leaking connection secrets
        degraded_app = create_app()
        with TestClient(degraded_app, raise_server_exceptions=False) as client:
            with patch("app.api.health.check_db_health", return_value=False):
                r_deg = client.get("/ready")
                assert r_deg.status_code == 503
                deg_detail = r_deg.json()["detail"]
                assert deg_detail["status"] == "degraded"
                assert deg_detail["postgres"] is False
                assert "password" not in json.dumps(deg_detail).lower()

    global_db_engine.sync_engine.dispose(close=False)


# ===========================================================================
# 2. Section 2A — Live Kafka Topics, Routing, Offset Commits, Retries & DLQ
# ===========================================================================


def test_day35_live_kafka_all_topics_routing_manual_commit_idempotency_and_dlq() -> None:
    """
    Real Kafka (127.0.0.1:9092) + Real PostgreSQL + Real Redis verification:
      - Idempotent topic creation across all 8 topics
      - `enable.auto.commit=False` enforcement + real broker committed offset advancement
      - End-to-end persistence for sysmon, zeek (SSL TSV), suricata, auth (sudo), windows_event_log
      - Zero commit when DLQ publish fails
      - Idempotent replay on duplicate ingestion_id (zero duplicate rows, clean offset commit)
      - Bounded retry recovery vs exhaustion -> autosoc.errors.ingestion (retryable=True)
      - All 4 DLQ topics populated and verified by live broker readback
    """
    async def _run() -> None:
        await _ensure_live_schema_or_skip()
        await _cleanup_dj_day35_pg()

        pg_eng, pg_fac = _make_pg_factory()
        live_redis = RedisService()
        live_kafka = KafkaService()
        created_raw_hashes: List[str] = []
        raw_consumer = None
        dlq_consumer = None

        with patch.object(settings, "KAFKA_BROKERS", "127.0.0.1:9092"), patch.object(
            settings, "REDIS_HOST", "127.0.0.1"
        ):
            try:
                await live_redis.connect()
                await live_kafka.connect()
                if live_kafka.admin is None:
                    pytest.skip("Live Kafka unavailable at 127.0.0.1:9092")
                    return
                if live_redis.client is None:
                    pytest.skip("Live Redis unavailable at 127.0.0.1:6379")
                    return

                all_topics = [t.value for t in KafkaTopic]
                assert await live_kafka.ensure_topics(all_topics, timeout_seconds=10.0) is True
                assert await live_kafka.ensure_topics(all_topics, timeout_seconds=10.0) is True

                md = await asyncio.to_thread(live_kafka.admin.list_topics, timeout=10.0)
                broker_topics = set(getattr(md, "topics", {}).keys())
                for topic_name in all_topics:
                    assert topic_name in broker_topics

                # Verify create_consumer strictly enforces manual commits
                group_id = f"day35-live-raw-{uuid4().hex[:8]}"
                raw_consumer = await asyncio.to_thread(
                    live_kafka.create_consumer, group_id=group_id, auto_offset_reset="latest"
                )
                assert settings.KAFKA_CONSUMER_AUTO_OFFSET_RESET in {"earliest", "latest"}
                await _subscribe_at_latest(raw_consumer, list(RAW_INGESTION_TOPICS))

                now = datetime.now(timezone.utc)
                now_iso = _iso_utc(now - timedelta(seconds=3))
                now_epoch = f"{now.timestamp() - 3:.3f}"

                sample_envelopes = [
                    _make_dj_envelope(
                        source_type="sysmon",
                        sensor_suffix="sysmon",
                        ingest_time=now_iso,
                        raw_payload=(
                            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
                            f"<EventRecordID>8801</EventRecordID><TimeCreated SystemTime='{now_iso}'/>"
                            "<Computer>wkst-day35.corp.local</Computer></System>"
                            "<EventData><Data Name='User'>CORP\\soc</Data>"
                            "<Data Name='Image'>C:\\Windows\\System32\\whoami.exe</Data>"
                            "<Data Name='CommandLine'>whoami /all</Data>"
                            "<Data Name='ProcessId'>4120</Data></EventData></Event>"
                        ),
                    ),
                    _make_dj_envelope(
                        source_type="zeek",
                        sensor_suffix="zeek",
                        ingest_time=now_iso,
                        raw_payload=(
                            "#separator \\x09\n#path\tssl\n"
                            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\tresumed\testablished\n"
                            f"{now_epoch}\tCDay35Ssl1\t10.0.10.25\t51234\t93.184.216.34\t443\tTLSv13\tTLS_AES_256_GCM_SHA384\tday35.example.com\tF\tT"
                        ),
                    ),
                    _make_dj_envelope(
                        source_type="suricata",
                        sensor_suffix="suricata",
                        ingest_time=now_iso,
                        raw_payload=json.dumps(
                            {
                                "timestamp": now_iso,
                                "event_type": "alert",
                                "host": "suricata-day35",
                                "src_ip": "10.0.0.50",
                                "dest_ip": "198.51.100.50",
                                "alert": {"severity": 2, "signature": "Day35 Live Suricata Verify"},
                            }
                        ),
                    ),
                    _make_dj_envelope(
                        source_type="auth",
                        sensor_suffix="auth-sudo",
                        ingest_time=now_iso,
                        raw_payload=(
                            f"{now_iso} bastion-day35 sudo[9011]: "
                            "alice : TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
                        ),
                    ),
                    _make_dj_envelope(
                        source_type="windows_event_log",
                        sensor_suffix="win-auth",
                        ingest_time=now_iso,
                        raw_payload=(
                            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                            f"<System><EventID>4625</EventID><EventRecordID>55102</EventRecordID><TimeCreated SystemTime='{now_iso}'/>"
                            "<Computer>DC-DAY35.corp.local</Computer></System>"
                            "<EventData><Data Name='TargetUserName'>svc_day35</Data>"
                            "<Data Name='IpAddress'>192.0.2.88</Data><Data Name='LogonType'>10</Data></EventData></Event>"
                        ),
                    ),
                ]

                expected_topics = {
                    "sysmon": KafkaTopic.RAW_SYSMON.value,
                    "zeek": KafkaTopic.RAW_ZEEK.value,
                    "suricata": KafkaTopic.RAW_SURICATA.value,
                    "auth": KafkaTopic.RAW_AUTH.value,
                    "windows_event_log": KafkaTopic.RAW_AUTH.value,
                }
                target_by_id: Dict[str, Dict[str, Any]] = {}
                for env_dict in sample_envelopes:
                    created_raw_hashes.append(env_dict["raw_hash"])
                    contract = _make_raw_contract(env_dict)
                    assert contract.topic.value == expected_topics[env_dict["source_type"]]
                    target_by_id[env_dict["ingestion_id"]] = env_dict
                    await live_kafka.publish_raw_envelope(contract)

                bridge = KafkaIngestionBridge(
                    kafka=live_kafka,
                    ingestion_service=IngestionService(dedup_cache=live_redis),
                    session_factory=pg_fac,
                    max_retries=2,
                    retry_base_delay_seconds=0.05,
                    retry_max_delay_seconds=0.1,
                )

                outcomes: Dict[str, Any] = {}
                committed_msgs_for_replay: Dict[str, Any] = {}
                for _ in range(60):
                    if len(outcomes) == len(target_by_id):
                        break
                    msg = await asyncio.to_thread(raw_consumer.poll, 0.5)
                    if msg is None or msg.error() is not None:
                        continue
                    out = await bridge.process_message(msg, consumer=raw_consumer)
                    if out.ingestion_id in target_by_id:
                        outcomes[out.ingestion_id] = (out, msg)
                        committed_msgs_for_replay[out.ingestion_id] = msg

                assert len(outcomes) == 5, f"Missing live Kafka raw messages; got {list(outcomes.keys())}"
                for ing_id, (out, msg) in outcomes.items():
                    assert out.outcome == "persisted"
                    assert out.committed is True
                    assert out.normalization_status == "normalized"
                    tp = TopicPartition(msg.topic(), msg.partition())
                    committed_tps = await asyncio.to_thread(raw_consumer.committed, [tp], 5.0)
                    assert committed_tps[0].offset >= msg.offset() + 1

                # Verify all 5 persisted in live PostgreSQL cleanly
                async with pg_fac() as s:
                    rows = (
                        await s.scalars(
                            select(NormalizedEvent).where(
                                NormalizedEvent.ingestion_id.in_(list(target_by_id.keys()))
                            )
                        )
                    ).all()
                    assert len(rows) == 5
                    assert all(r.event_id is not None for r in rows)

                # Replay exact same broker message -> duplicate_idempotent, zero extra PG rows
                replay_id, (_, replay_msg) = next(iter(outcomes.items()))
                replay_out = await bridge.process_message(replay_msg, consumer=raw_consumer)
                assert replay_out.outcome == "duplicate_idempotent"
                assert replay_out.committed is True
                async with pg_fac() as s:
                    cnt = await s.scalar(
                        select(RawEventEnvelope).where(RawEventEnvelope.ingestion_id == replay_id)
                    )
                    assert cnt is not None

                # Transient DB error on attempt 1 recovers on attempt 2 -> committed without DLQ
                class _TransientOnceIngestion(IngestionService):
                    def __init__(self, *args, **kwargs):
                        super().__init__(*args, **kwargs)
                        self.calls = 0

                    async def persist_raw_receipt(self, session, validation_result, *, source_event_id=None):
                        self.calls += 1
                        if self.calls == 1:
                            raise EventPersistenceError("transient day35 DB blip")
                        return await super().persist_raw_receipt(
                            session, validation_result, source_event_id=source_event_id
                        )

                transient_ing = _TransientOnceIngestion(dedup_cache=live_redis)
                bridge_retry_ok = KafkaIngestionBridge(
                    kafka=live_kafka,
                    ingestion_service=transient_ing,
                    session_factory=pg_fac,
                    max_retries=2,
                    retry_base_delay_seconds=0.02,
                    retry_max_delay_seconds=0.05,
                )
                retry_env = _make_dj_envelope(
                    source_type="suricata",
                    sensor_suffix="retry-recover",
                    ingest_time=now_iso,
                    raw_payload=json.dumps(
                        {"timestamp": now_iso, "event_type": "alert", "host": "day35-retry-ok", "alert": {"severity": 1}}
                    ),
                )
                created_raw_hashes.append(retry_env["raw_hash"])
                await live_kafka.publish_raw_envelope(_make_raw_contract(retry_env))
                retry_recovered = None
                for _ in range(30):
                    msg = await asyncio.to_thread(raw_consumer.poll, 0.5)
                    if msg is None or msg.error() is not None:
                        continue
                    out = await bridge_retry_ok.process_message(msg, consumer=raw_consumer)
                    if out.ingestion_id == retry_env["ingestion_id"]:
                        retry_recovered = out
                        break
                assert retry_recovered is not None
                assert transient_ing.calls == 2
                assert retry_recovered.outcome == "persisted" and retry_recovered.committed is True

                # Failed DLQ publication NEVER commits live broker offset
                broken_kafka = KafkaService()
                with patch.object(
                    broken_kafka, "publish_dead_letter", side_effect=RuntimeError("dlq broker down")
                ):
                    bridge_no_commit = KafkaIngestionBridge(
                        kafka=broken_kafka,
                        ingestion_service=IngestionService(dedup_cache=live_redis),
                        session_factory=pg_fac,
                    )
                    bad_json_env_id = str(uuid4())
                    await live_kafka.produce_message(
                        topic=KafkaTopic.RAW_SURICATA.value,
                        key=bad_json_env_id,
                        value=b"{corrupt-not-json",
                        headers={"correlation_id": f"nocommit-{bad_json_env_id[:8]}"},
                    )
                    uncommitted_msg = None
                    for _ in range(30):
                        msg = await asyncio.to_thread(raw_consumer.poll, 0.5)
                        if msg is None or msg.error() is not None:
                            continue
                        if msg.key() and msg.key().decode("utf-8", errors="ignore") == bad_json_env_id:
                            uncommitted_msg = msg
                            break
                    assert uncommitted_msg is not None
                    tp_nc = TopicPartition(uncommitted_msg.topic(), uncommitted_msg.partition())
                    before_committed = (await asyncio.to_thread(raw_consumer.committed, [tp_nc], 5.0))[0].offset
                    nc_out = await bridge_no_commit.process_message(uncommitted_msg, consumer=raw_consumer)
                    after_committed = (await asyncio.to_thread(raw_consumer.committed, [tp_nc], 5.0))[0].offset
                    assert nc_out.outcome == "failed_no_commit"
                    assert nc_out.committed is False
                    assert after_committed == before_committed

                # Subscribe to ALL 4 DLQ topics and verify live routing & payload schema
                dlq_topics = [
                    KafkaTopic.ERRORS_INGESTION.value,
                    KafkaTopic.ERRORS_PARSE.value,
                    KafkaTopic.ERRORS_VALIDATION.value,
                    KafkaTopic.UNSUPPORTED.value,
                ]
                dlq_consumer = await asyncio.to_thread(
                    live_kafka.create_consumer,
                    group_id=f"day35-live-dlq-{uuid4().hex[:8]}",
                    auto_offset_reset="latest",
                )
                await _subscribe_at_latest(dlq_consumer, dlq_topics)

                # 1) Reuse `uncommitted_msg` (corrupt JSON) -> autosoc.errors.ingestion (terminal)
                r_dlq_ing = await bridge.process_message(uncommitted_msg, consumer=raw_consumer)
                assert r_dlq_ing.dlq_topic == KafkaTopic.ERRORS_INGESTION.value
                assert r_dlq_ing.committed is True

                # 2) Bounded retry exhaustion -> autosoc.errors.ingestion (retryable=True)
                class _AlwaysFailIngestion(IngestionService):
                    async def persist_raw_receipt(self, *args, **kwargs):
                        raise EventPersistenceError("persistent PG outage")

                bridge_exhaust = KafkaIngestionBridge(
                    kafka=live_kafka,
                    ingestion_service=_AlwaysFailIngestion(dedup_cache=live_redis),
                    session_factory=pg_fac,
                    max_retries=2,
                    retry_base_delay_seconds=0.01,
                    retry_max_delay_seconds=0.02,
                )
                exhaust_env = _make_dj_envelope(
                    source_type="suricata",
                    sensor_suffix="exhaust",
                    ingest_time=now_iso,
                    raw_payload=json.dumps({"timestamp": now_iso, "event_type": "alert", "host": "day35-ex"}),
                )
                created_raw_hashes.append(exhaust_env["raw_hash"])
                await live_kafka.publish_raw_envelope(_make_raw_contract(exhaust_env))

                exhaust_out = None
                for _ in range(30):
                    msg = await asyncio.to_thread(raw_consumer.poll, 0.5)
                    if msg is None or msg.error() is not None:
                        continue
                    out = await bridge_exhaust.process_message(msg, consumer=raw_consumer)
                    if out.ingestion_id == exhaust_env["ingestion_id"]:
                        exhaust_out = out
                        break
                assert exhaust_out is not None
                assert exhaust_out.dlq_topic == KafkaTopic.ERRORS_INGESTION.value
                assert exhaust_out.attempts == 3

                # 3) Parse failure (<Event/> XML) -> autosoc.errors.parse
                parse_env = _make_dj_envelope(
                    source_type="sysmon", sensor_suffix="bad-parse", ingest_time=now_iso, raw_payload="<Event/>"
                )
                await live_kafka.publish_raw_envelope(_make_raw_contract(parse_env))

                # 4) Validation failure (missing timestamp) -> autosoc.errors.validation
                val_env = _make_dj_envelope(
                    source_type="suricata",
                    sensor_suffix="bad-val",
                    ingest_time=now_iso,
                    raw_payload=json.dumps({"event_type": "alert", "alert": {"severity": 2}}),
                )
                await live_kafka.publish_raw_envelope(_make_raw_contract(val_env))

                # 5) Unsupported source (auditd misrouted/arriving on raw topic) -> autosoc.unsupported
                unsup_env = _make_dj_envelope(
                    source_type="auditd",
                    sensor_suffix="unsup-auditd",
                    ingest_time=now_iso,
                    raw_payload="type=SYSCALL msg=audit(1732530000.0:1): arch=c000003e",
                )
                unsup_contract = _make_raw_contract(unsup_env)
                unsup_contract = unsup_contract.model_copy(update={"topic": KafkaTopic.RAW_AUTH})
                await live_kafka.publish_raw_envelope(unsup_contract)

                # Consume & route remaining 3 raw messages (parse, val, unsup)
                wanted_bad_ids = {
                    parse_env["ingestion_id"]: KafkaTopic.ERRORS_PARSE.value,
                    val_env["ingestion_id"]: KafkaTopic.ERRORS_VALIDATION.value,
                    unsup_env["ingestion_id"]: KafkaTopic.UNSUPPORTED.value,
                }
                seen_bad: Dict[str, str] = {}
                for _ in range(40):
                    if len(seen_bad) == len(wanted_bad_ids):
                        break
                    msg = await asyncio.to_thread(raw_consumer.poll, 0.5)
                    if msg is None or msg.error() is not None:
                        continue
                    out = await bridge.process_message(msg, consumer=raw_consumer)
                    if out.ingestion_id in wanted_bad_ids:
                        seen_bad[out.ingestion_id] = out.dlq_topic
                assert seen_bad == wanted_bad_ids

                # Verify ALL 4 live DLQ topics via broker readback
                dlq_matches: Dict[str, Dict[str, Any]] = {}
                for _ in range(40):
                    if {
                        exhaust_env["ingestion_id"],
                        parse_env["ingestion_id"],
                        val_env["ingestion_id"],
                        unsup_env["ingestion_id"],
                    }.issubset(dlq_matches.keys()):
                        break
                    dmsg = await asyncio.to_thread(dlq_consumer.poll, 0.5)
                    if dmsg is None or dmsg.error() is not None:
                        continue
                    body = json.loads(dmsg.value().decode("utf-8"))
                    cid_ing = body.get("correlation", {}).get("ingestion_id")
                    if cid_ing in {
                        exhaust_env["ingestion_id"],
                        parse_env["ingestion_id"],
                        val_env["ingestion_id"],
                        unsup_env["ingestion_id"],
                    }:
                        dlq_matches[cid_ing] = body

                assert dlq_matches[exhaust_env["ingestion_id"]]["target_topic"] == KafkaTopic.ERRORS_INGESTION.value
                assert dlq_matches[exhaust_env["ingestion_id"]]["retryable"] is True
                assert dlq_matches[exhaust_env["ingestion_id"]]["failure_disposition"] == FailureDisposition.RETRYABLE.value
                assert dlq_matches[parse_env["ingestion_id"]]["target_topic"] == KafkaTopic.ERRORS_PARSE.value
                assert dlq_matches[parse_env["ingestion_id"]]["failure_stage"] == PipelineFailureStage.PARSE.value
                assert dlq_matches[val_env["ingestion_id"]]["target_topic"] == KafkaTopic.ERRORS_VALIDATION.value
                assert dlq_matches[val_env["ingestion_id"]]["failure_stage"] == PipelineFailureStage.VALIDATION.value
                assert dlq_matches[unsup_env["ingestion_id"]]["target_topic"] == KafkaTopic.UNSUPPORTED.value
                assert dlq_matches[unsup_env["ingestion_id"]]["failure_stage"] == PipelineFailureStage.UNSUPPORTED.value
            finally:
                for c in (raw_consumer, dlq_consumer):
                    if c is not None:
                        try:
                            await asyncio.wait_for(asyncio.to_thread(c.close), timeout=5.0)
                        except Exception:
                            pass
                if live_redis.client is not None:
                    for h in created_raw_hashes:
                        try:
                            await live_redis.client.delete(build_raw_hash_dedup_key(h))
                        except Exception:
                            pass
                await live_kafka.close()
                await live_redis.close()
                await pg_eng.dispose()
                await _cleanup_dj_day35_pg()

    asyncio.run(_run())


def test_day35_live_kafka_outage_http_ingest_and_recovery() -> None:
    """
    Verify Kafka outage degrades /ready cleanly, leaves HTTP POST /api/v1/events/ingest
    201 OK against live PostgreSQL, recovers cleanly once Kafka returns, and supports
    repeated KafkaIngestionBridge start/stop cycles against the live broker.
    """
    asyncio.run(_ensure_live_schema_or_skip())
    asyncio.run(_cleanup_dj_day35_pg())

    now_iso = _iso_utc()
    outage_env = _make_dj_envelope(
        source_type="suricata",
        sensor_suffix="kafka-down",
        ingest_time=now_iso,
        raw_payload=json.dumps(
            {"timestamp": now_iso, "event_type": "alert", "host": "day35-outage-http", "alert": {"severity": 2}}
        ),
    )

    try:
        # 1. Kafka unreachable (closed port) -> HTTP /ingest works cleanly; /ready reports 503 kafka=False
        with patch.object(settings, "POSTGRES_SERVER", "127.0.0.1"), patch.object(
            settings, "REDIS_HOST", "127.0.0.1"
        ), patch.object(settings, "KAFKA_BROKERS", "127.0.0.1:59092"), patch.object(
            settings, "INFRA_CONNECT_TIMEOUT_SECONDS", 0.8
        ), patch.object(settings, "INFRA_HEALTH_TIMEOUT_SECONDS", 0.8):
            app_down = create_app()
            with TestClient(app_down, raise_server_exceptions=False) as client:
                r_ready_down = client.get("/ready")
                assert r_ready_down.status_code == 503
                assert r_ready_down.json()["detail"]["kafka"] is False

                r_ingest = client.post("/api/v1/events/ingest", json=outage_env)
                assert r_ingest.status_code == 201
                assert r_ingest.json()["normalization_status"] == "normalized"

        # 2. Kafka recovered -> KafkaService connects, bridge starts/stops cleanly twice, and publishes/consumes
        async def _verify_recovery() -> None:
            pg_eng, pg_fac = _make_pg_factory()
            live_kafka = KafkaService()
            live_redis = RedisService()
            rec_hash: Optional[str] = None
            with patch.object(settings, "KAFKA_BROKERS", "127.0.0.1:9092"), patch.object(
                settings, "REDIS_HOST", "127.0.0.1"
            ):
                try:
                    await live_kafka.connect()
                    await live_redis.connect()
                    if live_kafka.admin is None:
                        pytest.skip("Live Kafka unavailable at 127.0.0.1:9092")
                        return
                    assert await live_kafka.check_health() is True

                    group_id = f"day35-bridge-life-{uuid4().hex[:8]}"
                    with patch.object(settings, "KAFKA_CONSUMER_GROUP_ID", group_id), patch.object(
                        settings, "KAFKA_CONSUMER_AUTO_OFFSET_RESET", "latest"
                    ):
                        bridge = KafkaIngestionBridge(
                            kafka=live_kafka,
                            ingestion_service=IngestionService(dedup_cache=live_redis),
                            session_factory=pg_fac,
                        )
                        for _ in range(2):
                            await bridge.start()
                            assert bridge.is_running is True
                            await asyncio.sleep(0.35)
                            await bridge.stop()
                            assert bridge.is_running is False
                            assert bridge._consumer is None

                    # Publish & verify live consumption after recovery
                    rec_env = _make_dj_envelope(
                        source_type="suricata",
                        sensor_suffix="kafka-recovered",
                        ingest_time=_iso_utc(),
                        raw_payload=json.dumps(
                            {
                                "timestamp": _iso_utc(),
                                "event_type": "alert",
                                "host": "day35-recovered",
                                "alert": {"severity": 3},
                            }
                        ),
                    )
                    rec_hash = rec_env["raw_hash"]
                    rec_consumer = await asyncio.to_thread(
                        live_kafka.create_consumer,
                        group_id=f"day35-rec-{uuid4().hex[:8]}",
                        auto_offset_reset="latest",
                    )
                    bridge_rec = KafkaIngestionBridge(
                        kafka=live_kafka,
                        ingestion_service=IngestionService(dedup_cache=live_redis),
                        session_factory=pg_fac,
                    )
                    try:
                        await _subscribe_at_latest(rec_consumer, [KafkaTopic.RAW_SURICATA.value])
                        await live_kafka.publish_raw_envelope(_make_raw_contract(rec_env))
                        persisted = False
                        for _ in range(30):
                            msg = await asyncio.to_thread(rec_consumer.poll, 0.5)
                            if msg is None or msg.error() is not None:
                                continue
                            out = await bridge_rec.process_message(msg, consumer=rec_consumer)
                            if out.ingestion_id == rec_env["ingestion_id"]:
                                persisted = out.outcome == "persisted" and out.committed
                                break
                        assert persisted is True
                    finally:
                        await asyncio.to_thread(rec_consumer.close)
                finally:
                    if live_redis.client is not None:
                        for h in (outage_env["raw_hash"], rec_hash):
                            if h:
                                await live_redis.client.delete(build_raw_hash_dedup_key(h))
                    await live_kafka.close()
                    await live_redis.close()
                    await pg_eng.dispose()

        asyncio.run(_verify_recovery())
    finally:
        global_db_engine.sync_engine.dispose(close=False)
        asyncio.run(_cleanup_dj_day35_pg())


# ===========================================================================
# 3. Section 2B — Live Redis Concurrency, TTL Expiry, PG Fallback & Recovery
# ===========================================================================


def test_day35_live_redis_concurrency_ttl_pg_fallback_and_recovery() -> None:
    """
    Verify live Redis L1 dedup concurrency, real TTL expiration, propagation of
    possible_duplicate to PostgreSQL & HTTP API, live PG L2 fallback during Redis
    outage, and clean recovery after Redis returns.
    """
    async def _run() -> None:
        await _ensure_live_schema_or_skip()
        await _cleanup_dj_day35_pg()

        pg_eng, pg_fac = _make_pg_factory()
        live_redis = RedisService()
        cleanup_hashes: List[str] = []

        with patch.object(settings, "REDIS_HOST", "127.0.0.1"):
            try:
                await live_redis.connect()
                if live_redis.client is None:
                    pytest.skip("Live Redis unavailable at 127.0.0.1:6379")
                    return

                # 1. Concurrent SET NX EX burst -> 1 unique + 5 duplicates propagated to PG
                now_iso = _iso_utc()
                shared_payload = json.dumps(
                    {
                        "timestamp": now_iso,
                        "event_type": "alert",
                        "host": "day35-redis-race",
                        "alert": {"severity": 2, "signature": f"Race-{uuid4().hex[:8]}"},
                    }
                )
                shared_hash = compute_raw_hash(shared_payload)
                cleanup_hashes.append(shared_hash)
                await live_redis.client.delete(build_raw_hash_dedup_key(shared_hash))

                ing_svc = IngestionService(dedup_cache=live_redis)

                async def _ingest_one(idx: int):
                    env = _make_dj_envelope(
                        source_type="suricata",
                        sensor_suffix=f"race-{idx}",
                        ingest_time=now_iso,
                        raw_payload=shared_payload,
                    )
                    val_res = validate_ingestion_envelope(env)
                    async with pg_fac() as sess:
                        from app.events.normalization_service import NormalizationService

                        raw_row = await ing_svc.persist_raw_receipt(sess, val_res)
                        norm_row = await NormalizationService().normalize_and_persist(sess, raw_row)
                        return raw_row.possible_duplicate, norm_row

                race_results = await asyncio.gather(*[_ingest_one(i) for i in range(6)])
                dup_flags = [r[0] for r in race_results]
                assert dup_flags.count(False) == 1
                assert dup_flags.count(True) == 5

                for is_dup, norm_row in race_results:
                    if is_dup:
                        assert norm_row.event_metadata.get("possible_duplicate") is True
                    else:
                        assert norm_row.event_metadata.get("possible_duplicate") is not True

                # 2. Real Redis TTL expiry -> key re-appears fresh in Redis, PG still knows historical raw_hash
                ttl_payload = json.dumps(
                    {
                        "timestamp": _iso_utc(),
                        "event_type": "alert",
                        "host": "day35-redis-ttl",
                        "alert": {"severity": 1, "signature": f"TTL-{uuid4().hex[:8]}"},
                    }
                )
                ttl_hash = compute_raw_hash(ttl_payload)
                cleanup_hashes.append(ttl_hash)
                await live_redis.client.delete(build_raw_hash_dedup_key(ttl_hash))

                c1 = await live_redis.check_and_record_raw_hash(ttl_hash, ttl_seconds=2)
                c2 = await live_redis.check_and_record_raw_hash(ttl_hash, ttl_seconds=2)
                assert c1.is_duplicate is False and c2.is_duplicate is True
                await asyncio.sleep(2.3)
                c3 = await live_redis.check_and_record_raw_hash(ttl_hash, ttl_seconds=5)
                assert c3.checked is True and c3.is_duplicate is False

                # 3. Redis outage -> PostgreSQL L2 fallback catches duplicate & persists possible_duplicate=True
                outage_redis = RedisService()  # disconnected client (unavailable)
                outage_svc = IngestionService(dedup_cache=outage_redis)
                fb_payload = json.dumps(
                    {
                        "timestamp": _iso_utc(),
                        "event_type": "alert",
                        "host": "day35-pg-fallback",
                        "alert": {"severity": 3, "signature": f"Fallback-{uuid4().hex[:8]}"},
                    }
                )
                fb_hash = compute_raw_hash(fb_payload)
                cleanup_hashes.append(fb_hash)

                from app.events.normalization_service import NormalizationService

                norm_svc = NormalizationService()
                fb_env1 = _make_dj_envelope(
                    source_type="suricata",
                    sensor_suffix="fb-1",
                    ingest_time=_iso_utc(),
                    raw_payload=fb_payload,
                )
                fb_env2 = _make_dj_envelope(
                    source_type="suricata",
                    sensor_suffix="fb-2",
                    ingest_time=_iso_utc(),
                    raw_payload=fb_payload,
                )
                async with pg_fac() as sess:
                    r1 = await outage_svc.persist_raw_receipt(sess, validate_ingestion_envelope(fb_env1))
                    n1 = await norm_svc.normalize_and_persist(sess, r1)
                    assert r1.possible_duplicate is False
                    assert n1.event_metadata.get("possible_duplicate") is not True

                async with pg_fac() as sess:
                    r2 = await outage_svc.persist_raw_receipt(sess, validate_ingestion_envelope(fb_env2))
                    n2 = await norm_svc.normalize_and_persist(sess, r2)
                    assert r2.possible_duplicate is True
                    assert n2.event_metadata.get("possible_duplicate") is True

                # 4. Redis recovery -> check_health True & subsequent duplicate detection works via API
                assert await live_redis.check_health() is True
                rec_payload = json.dumps(
                    {
                        "timestamp": _iso_utc(),
                        "event_type": "alert",
                        "host": "day35-redis-recovered",
                        "alert": {"severity": 2, "signature": f"Rec-{uuid4().hex[:8]}"},
                    }
                )
                cleanup_hashes.append(compute_raw_hash(rec_payload))

                app_rec = create_app()
                with TestClient(app_rec, raise_server_exceptions=False) as client:
                    e_a = _make_dj_envelope(
                        source_type="suricata", sensor_suffix="rec-a", ingest_time=_iso_utc(), raw_payload=rec_payload
                    )
                    e_b = _make_dj_envelope(
                        source_type="suricata", sensor_suffix="rec-b", ingest_time=_iso_utc(), raw_payload=rec_payload
                    )
                    ra = client.post("/api/v1/events/ingest", json=e_a)
                    rb = client.post("/api/v1/events/ingest", json=e_b)
                    assert ra.status_code == 201 and ra.json()["possible_duplicate"] is False
                    assert rb.status_code == 201 and rb.json()["possible_duplicate"] is True

                    detail = client.get(f"/api/v1/events/normalized/{rb.json()['event_id']}")
                    assert detail.status_code == 200
                    assert detail.json()["metadata"]["possible_duplicate"] is True
            finally:
                if live_redis.client is not None:
                    for h in cleanup_hashes:
                        try:
                            await live_redis.client.delete(build_raw_hash_dedup_key(h))
                        except Exception:
                            pass
                await live_redis.close()
                await pg_eng.dispose()
                global_db_engine.sync_engine.dispose(close=False)
                await _cleanup_dj_day35_pg()

    asyncio.run(_run())


# ===========================================================================
# 4. Section 2C — Live PostgreSQL Migrations 001-008 & Rollback Recovery
# ===========================================================================


def test_day35_live_postgres_migrations_roundtrip_and_failure_recovery() -> None:
    """
    Verify live PostgreSQL schema matches Migrations 001-008 expectations,
    `_init_db_schema()` is idempotent, and controlled DB commit failures roll back
    cleanly without corrupting subsequent persistence.
    """
    async def _run() -> None:
        await _ensure_live_schema_or_skip()
        await _cleanup_dj_day35_pg()

        pg_eng, pg_fac = _make_pg_factory()
        try:
            async with pg_fac() as s:
                tables = set(
                    (
                        await s.scalars(
                            text(
                                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                            )
                        )
                    ).all()
                )
                assert {
                    "raw_event_envelopes",
                    "normalized_events",
                    "event_enrichments",
                    "detections",
                    "detection_lifecycle_history",
                }.issubset(tables)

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
                    "ix_raw_event_envelopes_ingestion_id",
                    "ix_normalized_events_ingestion_id",
                    "ix_normalized_events_event_id",
                    "ix_normalized_events_status",
                    "idx_normalized_events_host_lower",
                    "idx_normalized_events_metadata_gin",
                }.issubset(indexes)
                assert "ix_normalized_events_normalization_status" not in indexes

                constraints = set(
                    (
                        await s.scalars(
                            text(
                                "SELECT conname FROM pg_constraint "
                                "WHERE connamespace = 'public'::regnamespace"
                            )
                        )
                    ).all()
                )
                assert {
                    "uq_raw_event_envelopes_ingestion_id",
                    "ck_normalized_events_severity_range",
                    "ck_normalized_events_source_port_range",
                    "ck_normalized_events_destination_port_range",
                    "ck_detections_status_valid",
                    "uq_dlh_detection_prev_status",
                    "ck_dlh_valid_transition",
                }.issubset(constraints)

            # Controlled SQLAlchemy failure triggers rollback -> zero orphan rows -> recovery succeeds
            ing_svc = IngestionService(dedup_cache=RedisService())
            fail_env = _make_dj_envelope(
                source_type="suricata",
                sensor_suffix="db-rollback",
                ingest_time=_iso_utc(),
                raw_payload=json.dumps(
                    {"timestamp": _iso_utc(), "event_type": "alert", "host": "day35-db-rollback", "alert": {"severity": 2}}
                ),
            )
            async with pg_fac() as s:
                with patch.object(
                    s,
                    "commit",
                    side_effect=OperationalError("COMMIT", {}, Exception("simulated PG outage")),
                ):
                    with pytest.raises(EventPersistenceError):
                        await ing_svc.persist_raw_receipt(s, validate_ingestion_envelope(fail_env))

            async with pg_fac() as s:
                orphan = await s.scalar(
                    select(RawEventEnvelope).where(
                        RawEventEnvelope.ingestion_id == fail_env["ingestion_id"]
                    )
                )
                assert orphan is None

                # Clean retry / recovery with same ingestion_id succeeds cleanly
                recovered = await ing_svc.persist_raw_receipt(s, validate_ingestion_envelope(fail_env))
                assert recovered.ingestion_id == fail_env["ingestion_id"]
        finally:
            await pg_eng.dispose()
            await _cleanup_dj_day35_pg()

    asyncio.run(_run())

# ===========================================================================
# PART II — Pranjal Parser, Normalizer, Persistence & Readiness Suite
# ===========================================================================

_DAY35_SENSOR_PREFIX = "day35-pg-"


# ---------------------------------------------------------------------------
# Helpers & Real PostgreSQL Fixture
# ---------------------------------------------------------------------------


def _utc_now_ms(offset_seconds: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _make_pranjal_envelope(
    source_type: str,
    raw_payload: str,
    *,
    sensor_id: str = "sensor-day35-01",
    ingest_time: Optional[str] = None,
    ingestion_id: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time or _utc_now_ms(-2),
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


def _zeek_tsv(
    fields: List[str],
    row: List[str],
    *,
    types: Optional[List[str]] = None,
    path: Optional[str] = None,
    sep: str = "\t",
    sep_directive: str = r"\x09",
) -> str:
    lines = [
        f"#separator {sep_directive}",
        f"#set_separator{sep},",
        f"#empty_field{sep}(empty)",
        f"#unset_field{sep}-",
    ]
    if path is not None:
        lines.append(f"#path{sep}{path}")
    lines.append("#fields" + sep + sep.join(fields))
    if types is not None:
        lines.append("#types" + sep + sep.join(types))
    lines.append(sep.join(row))
    lines.append(f"#close{sep}2026-12-04-10-00-00")
    return "\n".join(lines)


def _sysmon_xml(
    event_id: str | int,
    *,
    time_created: str = "2026-12-04T09:50:00.125Z",
    computer: str = "wkst-day35.corp.local",
    event_record_id: str = "55001",
    namespace: str = "http://schemas.microsoft.com/win/2004/08/events/event",
    data: Optional[Dict[str, str]] = None,
) -> str:
    ns_attr = f" xmlns='{namespace}'" if namespace else ""
    data_xml = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in (data or {}).items())
    return (
        f"<Event{ns_attr}><System>"
        "<Provider Name='Microsoft-Windows-Sysmon'/>"
        f"<EventID>{event_id}</EventID>"
        f"<EventRecordID>{event_record_id}</EventRecordID>"
        f"<TimeCreated SystemTime='{time_created}'/>"
        f"<Computer>{computer}</Computer>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        f"</System><EventData>{data_xml}</EventData></Event>"
    )


def _win_auth_xml(
    event_id: str | int,
    *,
    time_created: str = "2026-12-04T09:50:00.250Z",
    computer: str = "dc-day35.corp.local",
    event_record_id: str = "88001",
    data: Optional[Dict[str, str]] = None,
) -> str:
    data_xml = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in (data or {}).items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
        f"<EventID>{event_id}</EventID>"
        f"<EventRecordID>{event_record_id}</EventRecordID>"
        f"<TimeCreated SystemTime='{time_created}'/>"
        f"<Computer>{computer}</Computer>"
        "<Channel>Security</Channel></System>"
        f"<EventData>{data_xml}</EventData></Event>"
    )


def _make_pg_session_factory():
    pg_uri = settings.async_database_uri.replace("@localhost:", "@127.0.0.1:")
    engine = create_async_engine(pg_uri, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, factory


async def _cleanup_pranjal_day35_pg() -> None:
    engine, factory = _make_pg_session_factory()
    try:
        async with factory() as session:
            subq = (
                RawEventEnvelope.__table__.select()
                .with_only_columns(RawEventEnvelope.ingestion_id)
                .where(RawEventEnvelope.sensor_id.like(f"{_DAY35_SENSOR_PREFIX}%"))
            )
            await session.execute(
                delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq))
            )
            await session.execute(
                delete(NormalizedEvent).where(
                    NormalizedEvent.sensor_id.like(f"{_DAY35_SENSOR_PREFIX}%")
                )
            )
            await session.execute(
                delete(RawEventEnvelope).where(
                    RawEventEnvelope.sensor_id.like(f"{_DAY35_SENSOR_PREFIX}%")
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


@pytest.fixture()
def live_pg_day35():
    """Live PostgreSQL fixture for real end-to-end Week 5 persistence verification."""
    engine, factory = _make_pg_session_factory()

    async def _ping() -> None:
        async with factory() as session:
            await session.execute(select(1))

    try:
        asyncio.run(_ping())
        asyncio.run(_cleanup_pranjal_day35_pg())
    except Exception as exc:
        asyncio.run(engine.dispose())
        pytest.skip(f"Live PostgreSQL unavailable for Day 35 verification: {exc}")
        return

    async def _override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        yield factory
    finally:
        app.dependency_overrides.clear()
        asyncio.run(engine.dispose())
        asyncio.run(_cleanup_pranjal_day35_pg())
        asyncio.run(close_db())
        asyncio.run(app_db_engine.dispose())


def _assert_contract_invariants(event: NormalizedSecurityEvent) -> None:
    assert event.event_id and event.ingestion_id and event.event_id != event.ingestion_id
    assert event.metadata["pipeline_version"] == PIPELINE_VERSION == "0.2.1"
    assert event.metadata["raw_hash"].startswith("sha256:")
    assert isinstance(event.metadata["source_fields"], dict)
    assert isinstance(event.metadata["tags"], list)
    for k, v in event.model_dump().items():
        if isinstance(v, str):
            assert v not in ("-", "(empty)"), f"Unset placeholder leaked into field {k}"


# ---------------------------------------------------------------------------
# Section 2.A — Complete Supported-Source Parser & Normalizer Matrix
# ---------------------------------------------------------------------------


def test_section_2a_sysmon_verification_matrix() -> None:
    parser = DeterministicSourceParser()
    normalizer = DeterministicEventNormalizer(parser=parser)
    assert isinstance(parser, SourceParserProtocol)
    assert isinstance(normalizer, EventNormalizerProtocol)

    sysmon_cases: List[Tuple[str, Dict[str, str], EventCategoryEnum, str, int]] = [
        (
            "1",
            {
                "User": "CORP\\SecOps",
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA --api-key=SysmonApi35",
                "ParentImage": r"C:\Windows\System32\cmd.exe",
                "ParentCommandLine": "cmd.exe /c runner.bat --password=ParentPw35",
                "ProcessId": "4120",
                "ParentProcessId": "1024",
                "Hashes": f"MD5={'a' * 32},SHA256={'b' * 64}",
            },
            EventCategoryEnum.PROCESS,
            "process.create",
            1,
        ),
        (
            "3",
            {
                "User": "CORP\\svc",
                "Image": r"C:\Windows\System32\curl.exe",
                "SourceIp": "10.10.1.5",
                "SourcePort": "54001",
                "DestinationIp": "198.51.100.77",
                "DestinationPort": "443",
                "Protocol": "tcp",
            },
            EventCategoryEnum.NETWORK,
            "network.connection",
            2,
        ),
        (
            "11",
            {
                "Image": r"C:\Windows\System32\notepad.exe",
                "TargetFilename": r"C:\Users\Public\stage.dll",
            },
            EventCategoryEnum.FILE,
            "file.create",
            1,
        ),
        (
            "12",
            {"EventType": "CreateKey", "TargetObject": r"HKLM\Software\Day35"},
            EventCategoryEnum.REGISTRY,
            "registry.create",
            1,
        ),
        (
            "12",
            {"EventType": "DeleteKey", "TargetObject": r"HKLM\Software\Day35"},
            EventCategoryEnum.REGISTRY,
            "registry.delete",
            1,
        ),
        (
            "13",
            {"EventType": "SetValue", "TargetObject": r"HKLM\Run\Agent", "Details": "x"},
            EventCategoryEnum.REGISTRY,
            "registry.modify",
            2,
        ),
        (
            "22",
            {"Image": r"C:\Windows\System32\nslookup.exe", "QueryName": "C2.DAY35.INVALID."},
            EventCategoryEnum.NETWORK,
            "network.dns",
            1,
        ),
    ]

    for eid, data, exp_cat, exp_type, exp_sev in sysmon_cases:
        xml = _sysmon_xml(eid, time_created="2026-12-04T15:00:00.500+05:30", data=data)
        res = normalizer.normalize_envelope(_make_pranjal_envelope("sysmon", xml))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
        ev = res.event
        assert ev is not None
        _assert_contract_invariants(ev)
        assert ev.source == SourceTypeEnum.SYSMON
        assert ev.event_category == exp_cat
        assert ev.event_type == exp_type
        assert ev.severity == exp_sev
        assert ev.timestamp == "2026-12-04T09:30:00.500Z"

    # Detailed inspection of Sysmon EventID 1 process/identity/redaction metadata
    res_proc = normalizer.normalize_envelope(_make_pranjal_envelope("sysmon", _sysmon_xml("1", data=sysmon_cases[0][1])))
    ev_proc = res_proc.event
    assert ev_proc.process == "powershell.exe"
    assert ev_proc.user == "secops"
    assert ev_proc.metadata["user_domain"] == "CORP"
    assert ev_proc.metadata["parent_process"] == "cmd.exe"
    assert ev_proc.metadata["pid"] == 4120
    assert ev_proc.metadata["parent_pid"] == 1024
    assert ev_proc.file_hash == f"sha256:{'b' * 64}"
    assert "-EncodedCommand SQBFAFgA" in (ev_proc.command_line or "")
    assert "SysmonApi35" not in (ev_proc.command_line or "")
    assert "ParentPw35" not in json.dumps(ev_proc.metadata["source_fields"])

    # Unknown Sysmon EventID -> mapped to "unknown" with warning
    res_unknown_eid = normalizer.normalize_envelope(_make_pranjal_envelope("sysmon", _sysmon_xml("99", data={"Info": "x"})))
    assert res_unknown_eid.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
    assert res_unknown_eid.event.event_type == "unknown"
    assert res_unknown_eid.event.event_category == EventCategoryEnum.UNKNOWN

    # Malformed XML, non-Event root, missing System/EventID, XXE
    for bad_xml in (
        "<Event><System><EventID>1</EventID></Event>",
        "<Root><System><EventID>1</EventID></System></Root>",
        "<Event><EventData/></Event>",
        "<Event><System><Computer>h1</Computer></System></Event>",
        "<!DOCTYPE x [<!ENTITY xx 'evil'>]><Event><System><EventID>1</EventID></System></Event>",
    ):
        res_bad = normalizer.normalize_envelope(_make_pranjal_envelope("sysmon", bad_xml))
        assert res_bad.normalization_status == NormalizationStatusEnum.FAILED
        assert res_bad.event is None


def test_section_2a_suricata_verification_matrix() -> None:
    normalizer = DeterministicEventNormalizer()

    suricata_cases: List[Tuple[Dict[str, Any], EventCategoryEnum, str, int, Optional[str]]] = [
        (
            {
                "timestamp": "2026-12-04T09:51:00.000Z",
                "event_type": "alert",
                "host": "sensor-sur-01",
                "src_ip": "192.0.2.5",
                "dest_ip": "198.51.100.8",
                "src_port": 51000,
                "dest_port": 443,
                "proto": "TCP",
                "flow_id": 987654,
                "alert": {"severity": 1, "signature": "ET MALWARE Alert"},
                "tls": {"sni": "MAL.DAY35.INVALID."},
            },
            EventCategoryEnum.ALERT,
            "alert.ids",
            5,
            "mal.day35.invalid",
        ),
        (
            {"timestamp": "2026-12-04T09:51:01Z", "event_type": "flow", "host": "s1", "proto": "UDP", "dns": {"rrname": "ignored.invalid"}},
            EventCategoryEnum.NETWORK,
            "network.connection",
            1,
            None,
        ),
        (
            {"timestamp": "2026-12-04T09:51:02Z", "event_type": "dns", "host": "s1", "proto": "UDP", "dns": {"rrname": "Q.DAY35.INVALID."}},
            EventCategoryEnum.NETWORK,
            "network.dns",
            1,
            "q.day35.invalid",
        ),
        (
            {
                "timestamp": "2026-12-04T09:51:03Z",
                "event_type": "http",
                "host": "s1",
                "http": {
                    "hostname": "API.DAY35.INVALID",
                    "url": "https://user:SurPw35@api.day35.invalid/v1?token=SurTok35",
                    "headers": {"Authorization": "Bearer SurBearer35"},
                },
            },
            EventCategoryEnum.NETWORK,
            "network.http",
            1,
            "api.day35.invalid",
        ),
        (
            {"timestamp": "2026-12-04T09:51:04Z", "event_type": "tls", "host": "s1", "tls": {"sni": "TLS.DAY35.INVALID"}},
            EventCategoryEnum.NETWORK,
            "network.connection",
            1,
            "tls.day35.invalid",
        ),
        (
            {"timestamp": "2026-12-04T09:51:05Z", "event_type": "fileinfo", "host": "s1", "fileinfo": {"filename": "drop.exe", "sha256": "D" * 64}},
            EventCategoryEnum.FILE,
            "file.create",
            1,
            None,
        ),
        (
            {"timestamp": "2026-12-04T09:51:06Z", "event_type": "anomaly", "host": "s1"},
            EventCategoryEnum.ALERT,
            "alert.anomaly",
            1,
            None,
        ),
    ]

    for payload_dict, exp_cat, exp_type, exp_sev, exp_domain in suricata_cases:
        res = normalizer.normalize_envelope(_make_pranjal_envelope("suricata", json.dumps(payload_dict)))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
        ev = res.event
        _assert_contract_invariants(ev)
        assert ev.event_category == exp_cat
        assert ev.event_type == exp_type
        assert ev.severity == exp_sev
        assert ev.domain == exp_domain
        meta_blob = json.dumps(ev.metadata)
        for leak in ("SurPw35", "SurTok35", "SurBearer35"):
            assert leak not in meta_blob

    # Unknown Suricata event_type -> "unknown" + warning; malformed / non-object -> FAILED
    r_unk = normalizer.normalize_envelope(
        _make_pranjal_envelope("suricata", json.dumps({"timestamp": "2026-12-04T09:51:07Z", "event_type": "custom_proto", "host": "s1"}))
    )
    assert r_unk.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
    assert r_unk.event.event_type == "unknown"

    for bad_sur in ("[]", "{broken", '{"timestamp": "2026-12-04T09:51:00Z", "bad": NaN}'):
        r_bad = normalizer.normalize_envelope(_make_pranjal_envelope("suricata", bad_sur))
        assert r_bad.normalization_status == NormalizationStatusEnum.FAILED


def test_section_2a_zeek_seven_formats_tsv_and_json_matrix() -> None:
    normalizer = DeterministicEventNormalizer()
    assert SUPPORTED_ZEEK_TSV_PATHS == frozenset(
        {"conn", "dns", "http", "ssl", "files", "weird", "notice"}
    )

    sha = "e" * 64
    tsv_cases: List[Tuple[str, str, EventCategoryEnum, str, int, Optional[str]]] = [
        (
            "conn",
            _zeek_tsv(
                ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state"],
                ["1796378400.5", "ZC35", "192.0.2.1", "50001", "198.51.100.1", "443", "tcp", "tls", "SF"],
                types=["time", "string", "addr", "port", "addr", "port", "enum", "string", "string"],
                path="conn",
            ),
            EventCategoryEnum.NETWORK,
            "network.connection",
            1,
            None,
        ),
        (
            "dns",
            _zeek_tsv(
                ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "answers"],
                ["1796378401.0", "ZD35", "192.0.2.1", "53010", "198.51.100.53", "53", "udp", "SUB.DAY35.INVALID.", "A", "203.0.113.10"],
                types=["time", "string", "addr", "port", "addr", "port", "enum", "string", "string", "vector[string]"],
                path="dns",
            ),
            EventCategoryEnum.NETWORK,
            "network.dns",
            1,
            "sub.day35.invalid",
        ),
        (
            "http",
            _zeek_tsv(
                ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "method", "host", "uri", "status_code", "tags"],
                ["1796378402.0", "ZH35", "192.0.2.1", "50002", "93.184.216.34", "80", "GET", "WEB.DAY35.INVALID", "/?api_key=ZeekHttp35", "200", "URI_SQLI"],
                types=["time", "string", "addr", "port", "addr", "port", "string", "string", "string", "count", "set[enum]"],
                path="http",
            ),
            EventCategoryEnum.NETWORK,
            "network.http",
            1,
            "web.day35.invalid",
        ),
        (
            "ssl",
            _zeek_tsv(
                ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "version", "cipher", "server_name", "resumed", "established"],
                ["1796378403.0", "ZS35", "192.0.2.1", "50003", "93.184.216.34", "443", "TLSv13", "TLS_AES_256_GCM_SHA384", "TLS.DAY35.INVALID", "F", "T"],
                types=["time", "string", "addr", "port", "addr", "port", "string", "string", "string", "bool", "bool"],
                path="ssl",
            ),
            EventCategoryEnum.NETWORK,
            "network.connection",
            1,
            "tls.day35.invalid",
        ),
        (
            "files",
            _zeek_tsv(
                ["ts", "fuid", "tx_hosts", "rx_hosts", "source", "depth", "mime_type", "filename", "sha256"],
                ["1796378404.0", "ZF35", "198.51.100.9", "192.0.2.1", "HTTP", "0", "application/x-dosexec", "payload.exe", sha],
                types=["time", "string", "set[addr]", "set[addr]", "string", "count", "string", "string", "string"],
                path="files",
            ),
            EventCategoryEnum.FILE,
            "file.create",
            1,
            None,
        ),
        (
            "weird",
            _zeek_tsv(
                ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "name", "addl", "notice", "peer"],
                ["1796378405.0", "ZW35", "192.0.2.1", "50004", "198.51.100.1", "443", "bad_TCP_checksum", "-", "F", "worker-1"],
                types=["time", "string", "addr", "port", "addr", "port", "string", "string", "bool", "string"],
                path="weird",
            ),
            EventCategoryEnum.NETWORK,
            "network.alert",
            2,
            None,
        ),
        (
            "notice",
            _zeek_tsv(
                ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "note", "msg", "sub", "src", "dst", "severity"],
                ["1796378406.0", "-", "-", "-", "-", "-", "Scan::Port_Scan", "Port scan detected", "-", "198.51.100.99", "192.0.2.10", "critical"],
                types=["time", "string", "addr", "port", "addr", "port", "string", "string", "string", "addr", "addr", "string"],
                path="notice",
            ),
            EventCategoryEnum.ALERT,
            "alert.ids",
            4,
            None,
        ),
    ]

    for log_name, payload, exp_cat, exp_type, exp_sev, exp_domain in tsv_cases:
        res = normalizer.normalize_envelope(_make_pranjal_envelope("zeek", payload))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
        ev = res.event
        _assert_contract_invariants(ev)
        assert ev.event_category == exp_cat
        assert ev.event_type == exp_type
        assert ev.severity == exp_sev
        assert ev.domain == exp_domain
        assert ev.metadata["source_fields"]["log_type"] == log_name
        assert "ZeekHttp35" not in json.dumps(ev.metadata)

    # Matching JSON objects for all 7 Zeek log types (+ tls alias)
    json_cases = [
        {"ts": 1796378410.0, "log_type": "conn", "uid": "JC1", "proto": "tcp", "conn_state": "SF"},
        {"ts": 1796378411.0, "log_type": "dns", "uid": "JD1", "query": "json.day35.invalid."},
        {"ts": 1796378412.0, "log_type": "http", "uid": "JH1", "method": "GET", "host": "h.day35.invalid", "uri": "/ok"},
        {"ts": 1796378413.0, "log_type": "ssl", "uid": "JS1", "server_name": "s.day35.invalid"},
        {"ts": 1796378413.5, "log_type": "tls", "uid": "JT1", "server_name": "t.day35.invalid"},
        {"ts": 1796378414.0, "log_type": "files", "fuid": "JF1", "sha256": sha},
        {"ts": 1796378415.0, "log_type": "weird", "uid": "JW1", "name": "dns_unmatched_reply", "notice": False},
        {"ts": 1796378416.0, "log_type": "notice", "uid": "JN1", "note": "Intel::Notice", "severity": "warning"},
    ]
    for obj in json_cases:
        res_j = normalizer.normalize_envelope(_make_pranjal_envelope("zeek", json.dumps(obj)))
        assert res_j.normalization_status == NormalizationStatusEnum.NORMALIZED
        assert res_j.event.metadata["source_fields"]["log_format"] == "zeek_json"

    # Custom pipe separator + hex escapes
    pipe_tsv = _zeek_tsv(
        ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "method", "host", "uri"],
        ["1796378420.0", "ZP35", "192.0.2.1", "55555", "93.184.216.34", "80", "GET", "pipe.invalid", r"/a\x7cb\\c"],
        sep="|",
        sep_directive="|",
        path="http",
    )
    res_pipe = normalizer.normalize_envelope(_make_pranjal_envelope("zeek", pipe_tsv))
    assert res_pipe.event.metadata["source_fields"]["uri"] == r"/a|b\c"

    # Spoofed/conflicting _path vs log_type and cross-log field isolation fail deterministically
    res_conflict = normalizer.normalize_envelope(
        _make_pranjal_envelope("zeek", json.dumps({"ts": 1796378410.0, "_path": "conn", "log_type": "dns"}))
    )
    assert res_conflict.normalization_status == NormalizationStatusEnum.FAILED

    res_cross_col = normalizer.normalize_envelope(
        _make_pranjal_envelope(
            "zeek",
            _zeek_tsv(["ts", "uid", "query"], ["1796378410.0", "ZBad", "x.invalid"], path="conn"),
        )
    )
    assert res_cross_col.normalization_status == NormalizationStatusEnum.UNSUPPORTED

    res_dns_bad_col = normalizer.normalize_envelope(
        _make_pranjal_envelope(
            "zeek",
            _zeek_tsv(["ts", "uid", "query", "method"], ["1796378410.0", "ZBad2", "x.invalid", "GET"], path="dns"),
        )
    )
    assert res_dns_bad_col.normalization_status == NormalizationStatusEnum.FAILED


def test_section_2a_windows_eventlog_verification_matrix() -> None:
    normalizer = DeterministicEventNormalizer()
    assert SUPPORTED_WINDOWS_AUTH_EVENT_IDS == frozenset(
        {"4624", "4625", "4634", "4648", "4768", "4769", "4776"}
    )

    win_cases: List[Tuple[str, Dict[str, str], str, int, Optional[int], Optional[str]]] = [
        ("4624", {"TargetUserName": "CORP\\Alice", "IpAddress": "198.51.100.1", "IpPort": "5001", "LogonType": "3"}, "auth.logon", 1, 3, "network"),
        ("4625", {"TargetUserName": "Alice", "TargetDomainName": "CORP", "IpAddress": "198.51.100.2", "LogonType": "10"}, "auth.failure", 2, 10, "remote_interactive"),
        ("4634", {"TargetUserName": "Alice", "TargetDomainName": "CORP", "LogonType": "2"}, "auth.logoff", 1, 2, "interactive"),
        ("4648", {"TargetUserName": "svc-deploy", "TargetDomainName": "CORP", "IpAddress": "10.0.0.5"}, "auth.logon", 1, None, None),
        ("4768", {"TargetUserName": "Alice", "TargetDomainName": "CORP", "Status": "0x0", "IpAddress": "198.51.100.1"}, "auth.logon", 1, None, None),
        ("4769", {"TargetUserName": "Alice", "TargetDomainName": "CORP", "Status": "0xC000006D"}, "auth.failure", 2, None, None),
        ("4776", {"TargetUserName": "Alice", "Status": "0xC000006A", "LogonType": "99"}, "auth.failure", 2, 99, None),
    ]

    for eid, data, exp_type, exp_sev, exp_lt, exp_lt_name in win_cases:
        res = normalizer.normalize_envelope(_make_pranjal_envelope("windows_event_log", _win_auth_xml(eid, data=data)))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED
        ev = res.event
        _assert_contract_invariants(ev)
        assert ev.source == SourceTypeEnum.WINDOWS_EVENT_LOG
        assert ev.event_category == EventCategoryEnum.AUTH
        assert ev.event_type == exp_type
        assert ev.severity == exp_sev
        sf = ev.metadata["source_fields"]
        assert sf["auth_format"] == "windows_event_log_xml"
        assert sf.get("logon_type") == exp_lt
        assert sf.get("logon_type_name") == exp_lt_name

    # XXE & missing System fields fail deterministically
    for bad_win_xml in (
        "<!DOCTYPE e [<!ENTITY x 'y'>]>" + _win_auth_xml("4624"),
        "<Event><System><EventID>4624</EventID><Computer>DC1</Computer></System></Event>",
        "<Event><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-04T09:50:00Z'/></System></Event>",
    ):
        res_bad = normalizer.normalize_envelope(_make_pranjal_envelope("windows_event_log", bad_win_xml))
        assert res_bad.normalization_status == NormalizationStatusEnum.FAILED


def test_section_2a_linux_auth_syslog_and_sudo_short_flag_redaction() -> None:
    normalizer = DeterministicEventNormalizer()

    # 1. sshd coverage
    for line, exp_type, exp_sev, exp_user in (
        ("2026-12-04T09:52:00Z bastion sshd[101]: Accepted publickey for ops from 198.51.100.20 port 51020 ssh2", "auth.logon", 1, "ops"),
        ("2026-12-04T09:52:01Z bastion sshd[102]: Failed password for invalid user admin from 198.51.100.21 port 51021 ssh2", "auth.failure", 2, "admin"),
        ("2026-12-04T09:52:02Z bastion sshd[103]: Invalid user guest from 198.51.100.22 port 51022", "auth.failure", 2, "guest"),
        ("2026-12-04T09:52:03Z bastion sshd[104]: Disconnected from user ops 198.51.100.20 port 51020", "auth.logoff", 1, "ops"),
        ("2026-12-04T09:52:04Z bastion sshd[105]: pam_unix(sshd:session): session opened for user ops(uid=1000) by (uid=0)", "auth.logon", 1, "ops"),
    ):
        r = normalizer.normalize_envelope(_make_pranjal_envelope("auth", line))
        assert r.normalization_status == NormalizationStatusEnum.NORMALIZED
        _assert_contract_invariants(r.event)
        assert r.event.event_type == exp_type
        assert r.event.severity == exp_sev
        assert r.event.user == exp_user
        assert r.event.protocol == ProtocolEnum.SSH
        assert r.event.metadata["source_fields"]["auth_format"] == "linux_sshd_syslog"

    # 2. sudo with BOTH PWD working_directory and `-p <secret>` + URI + `--password` redaction across ALL fields
    sudo_secret_line = (
        "2026-12-04T09:53:00Z bastion sudo[201]: "
        "alice : TTY=pts/0 ; PWD=/opt/deploy ; USER=root ; "
        "COMMAND=/usr/bin/mysql -u root -p SudoShortPw35 --password=SudoLongPw35 https://svc:UriPw35@db.local/app"
    )
    r_sudo = normalizer.normalize_envelope(_make_pranjal_envelope("auth", sudo_secret_line))
    assert r_sudo.normalization_status == NormalizationStatusEnum.NORMALIZED
    ev_sudo = r_sudo.event
    _assert_contract_invariants(ev_sudo)
    assert ev_sudo.event_type == "auth.logon"
    assert ev_sudo.process == "sudo"
    assert ev_sudo.metadata["source_fields"]["working_directory"] == "/opt/deploy"
    for leak in ("SudoShortPw35", "SudoLongPw35", "UriPw35"):
        assert leak not in (ev_sudo.command_line or "")
        assert leak not in ev_sudo.metadata["source_fields"]["command"]
        assert leak not in ev_sudo.metadata["source_fields"]["message"]
        assert leak not in json.dumps(ev_sudo.metadata)

    # 3. sudo failures & CWD working_directory fallback
    r_sudo_fail = normalizer.normalize_envelope(
        _make_pranjal_envelope(
            "auth",
            "2026-12-04T09:53:05Z bastion sudo[202]: bob : 3 incorrect password attempts ; TTY=pts/1 ; CWD=/tmp ; USER=root ; COMMAND=/bin/sh",
        )
    )
    assert r_sudo_fail.event.event_type == "auth.failure"
    assert r_sudo_fail.event.metadata["source_fields"]["working_directory"] == "/tmp"

    # 4. su / su-l success, failure & PAM
    for line, exp_type in (
        ("2026-12-04T09:54:00Z bastion su[301]: Successful su for root by alice", "auth.logon"),
        ("2026-12-04T09:54:01Z bastion su[302]: (to root) alice on pts/0", "auth.logon"),
        ("2026-12-04T09:54:02Z bastion su-l[303]: FAILED SU (to root) bob on pts/1", "auth.failure"),
        ("2026-12-04T09:54:03Z bastion su[304]: pam_unix(su:session): session closed for user root", "auth.logoff"),
    ):
        r_su = normalizer.normalize_envelope(_make_pranjal_envelope("auth", line))
        assert r_su.normalization_status == NormalizationStatusEnum.NORMALIZED
        assert r_su.event.event_type == exp_type
        assert r_su.event.metadata["source_fields"]["auth_format"] == "linux_su_syslog"

    # 5. Rejected unsupported / malformed syslog lines
    for bad_line in (
        "2026-12-04T09:54:04Z bastion cron[401]: (root) CMD (/usr/bin/id)",
        "2026-12-04T09:54:05Z bastion sudo[402]: alice : PWD=/tmp ; USER=root",
        "Dec  4 09:54:06 bastion sshd[1]: Accepted password for alice from 10.0.0.1 port 22",
    ):
        assert normalizer.normalize_envelope(_make_pranjal_envelope("auth", bad_line)).normalization_status == NormalizationStatusEnum.FAILED


# ---------------------------------------------------------------------------
# Section 2.B & 2.C — Unsupported Isolation & Normalization Consistency
# ---------------------------------------------------------------------------


def test_section_2b_unsupported_source_isolation() -> None:
    normalizer = DeterministicEventNormalizer()
    assert SUPPORTED_PARSER_SOURCES == frozenset(
        {"suricata", "sysmon", "zeek", "auth", "windows_event_log"}
    )

    for src, payload in (
        ("custom", json.dumps({"msg": "custom event"})),
        ("auditd", "type=SYSCALL msg=audit(1796378400.0:1): arch=c000003e"),
        ("osquery", json.dumps({"name": "pack_procs", "calendarTime": "2026-12-04T10:00:00Z"})),
        ("zeek", _zeek_tsv(["ts", "id", "certificate.subject"], ["1796378400.0", "FX1", "CN=example"], path="x509")),
        ("windows_event_log", _win_auth_xml("4688", data={"NewProcessName": "cmd.exe"})),
        ("sysmon", _sysmon_xml("4", data={"State": "Started"})),
        ("sysmon", _sysmon_xml("16", data={"Configuration": "sysmon.xml"})),
    ):
        res = normalizer.normalize_envelope(_make_pranjal_envelope(src, payload))
        assert res.normalization_status == NormalizationStatusEnum.UNSUPPORTED
        assert res.event is None
        assert any(
            err.category == ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE
            for err in res.errors
        )


def test_section_2c_normalization_consistency_bounds_and_version() -> None:
    assert PIPELINE_VERSION == "0.2.1"

    # 1. DST & IANA timezone normalization (including winter EST vs summer EDT & Asia/Kolkata)
    ny_norm = DeterministicEventNormalizer(naive_timestamp_timezone="America/New_York")
    r_winter = ny_norm.normalize_envelope(
        _make_pranjal_envelope("suricata", json.dumps({"timestamp": "2026-01-15T10:00:00", "event_type": "flow", "host": "h1"}))
    )
    r_summer = ny_norm.normalize_envelope(
        _make_pranjal_envelope("suricata", json.dumps({"timestamp": "2026-07-15T10:00:00", "event_type": "flow", "host": "h1"}))
    )
    assert r_winter.event.timestamp == "2026-01-15T15:00:00.000Z"
    assert r_summer.event.timestamp == "2026-07-15T14:00:00.000Z"

    ist_norm = DeterministicEventNormalizer(naive_timestamp_timezone="Asia/Kolkata")
    r_ist = ist_norm.normalize_envelope(
        _make_pranjal_envelope("suricata", json.dumps({"timestamp": "2026-12-04T10:00:00", "event_type": "flow", "host": "h1"}))
    )
    assert r_ist.event.timestamp == "2026-12-04T04:30:00.000Z"

    # 2. Metadata depth limits (MAX_METADATA_DEPTH == 6) & Stage 4A/4B validation checks
    assert MAX_METADATA_DEPTH == 6
    deep_meta: Dict[str, Any] = {"leaf": "ok"}
    for _ in range(MAX_METADATA_DEPTH + 1):
        deep_meta = {"nested": deep_meta}
    meta_issues = validate_event_metadata(
        {
            "ingest_time": _utc_now_ms(),
            "pipeline_version": PIPELINE_VERSION,
            "raw_hash": "sha256:" + ("a" * 64),
            "source_fields": deep_meta,
        },
        require_provenance_keys=True,
    )
    assert any("nesting depth" in i.message.lower() for i in meta_issues)

    # 3. Stage 4A recovery (severity clamping & invalid file_hash clearing) + 4B warnings
    now = datetime.now(timezone.utc)
    future_ev = {
        "event_id": str(uuid4()),
        "ingestion_id": str(uuid4()),
        "timestamp": _utc_now_ms(600),
        "source": "suricata",
        "event_category": "network",
        "event_type": "network.connection",
        "host": "h1",
        "severity": 99,
        "file_hash": "not-a-valid-hash",
        "source_port": 443,  # missing source_ip -> port_ip_mismatch
        "raw_event": "x",
        "metadata": {
            "ingest_time": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "pipeline_version": PIPELINE_VERSION,
            "raw_hash": "sha256:" + ("a" * 64),
            "source_fields": {},
        },
    }
    disp, msgs = validate_normalized_event_semantics(future_ev, max_skew_seconds=60, now_utc=now)
    assert disp == IngestionDisposition.ACCEPTED_WITH_WARNINGS.value
    assert future_ev["severity"] == 5
    assert future_ev["file_hash"] is None
    assert future_ev["metadata"]["timestamp_future"] is True
    assert any("severity_clamped" in m for m in msgs)
    assert any("file_hash_sanitized" in m for m in msgs)
    assert any("port_ip_mismatch" in m for m in msgs)
    assert any("timestamp_future" in m for m in msgs)

    # 4. Duplicate flag propagation & oversized raw_event UTF-8 truncation at NormalizationService
    mem_factory, mem_sess = _make_memory_session_factory()
    oversized_cmd = "é" * 40_000  # > 65,536 bytes UTF-8
    big_sysmon = _sysmon_xml("1", data={"Image": r"C:\Windows\cmd.exe", "CommandLine": f"cmd.exe /c {oversized_cmd}"})

    async def _run_trunc() -> None:
        async with mem_factory() as s:
            raw_row = RawEventEnvelope(
                ingestion_id=str(uuid4()),
                source_type="sysmon",
                sensor_id="mem-dup",
                ingest_time=_utc_now_ms(-1),
                raw_hash=compute_raw_hash(big_sysmon),
                raw_payload=big_sysmon,
                payload_size_bytes=len(big_sysmon.encode("utf-8")),
                possible_duplicate=True,
                processing_status="accepted",
            )
            s.raw_rows.append(raw_row)
            svc = NormalizationService(validator=SemanticEventValidator())
            persisted = await svc.normalize_and_persist(s, raw_row)
            assert persisted.normalization_status == "normalized_with_warnings"
            assert persisted.event_metadata["possible_duplicate"] is True
            assert persisted.event_metadata["raw_truncated"] is True
            assert any("truncat" in w.lower() for w in persisted.normalization_warnings)

    asyncio.run(_run_trunc())


# ---------------------------------------------------------------------------
# Section 2.D & 2.F — Real Live PostgreSQL Round Trips + Week 6 Schema Readiness
# ---------------------------------------------------------------------------


def _build_compatibility_features_snapshot(norm_event_json: Dict[str, Any]) -> EventFeatures:
    """
    Read-only Week 5 -> Week 6 compatibility helper validating that all Week 6
    EventFeatures sub-models can be constructed strictly from Week 5 outputs.
    (Verification-only helper; does NOT implement Week 6 detection/feature engine.)
    """
    meta = norm_event_json["metadata"]
    ts_str = norm_event_json["timestamp"]
    dt = datetime.fromisoformat(ts_str[:-1] + "+00:00" if ts_str.endswith("Z") else ts_str)

    src_ip = norm_event_json.get("source_ip")
    dst_ip = norm_event_json.get("destination_ip")
    src_private = ipaddress.ip_address(src_ip).is_private if src_ip else None
    dst_private = ipaddress.ip_address(dst_ip).is_private if dst_ip else None

    dst_port = norm_event_json.get("destination_port")
    cmd = norm_event_json.get("command_line")
    domain = norm_event_json.get("domain")
    proc_path = meta.get("process_path")
    sf = meta.get("source_fields") or {}
    file_candidate = (
        proc_path
        or sf.get("TargetFilename")
        or sf.get("filename")
        or (sf.get("fileinfo") or {}).get("filename")
    )
    ext = Path(file_candidate).suffix.lower() if isinstance(file_candidate, str) and "." in Path(file_candidate).name else None

    return EventFeatures(
        categorical=CategoricalFeatures(
            event_type=norm_event_json["event_type"],
            event_category=norm_event_json["event_category"],
            source=norm_event_json["source_type"],
            protocol=norm_event_json.get("protocol"),
            severity=norm_event_json["severity"],
            is_internal_src=meta.get("is_internal_src"),
            is_internal_dst=meta.get("is_internal_dst"),
        ),
        network=NetworkFeatures(
            src_ip_private=src_private,
            dst_ip_private=dst_private,
            dst_port_well_known=(0 <= dst_port <= 1023) if dst_port is not None else None,
            dst_port_suspicious=(dst_port in {4444, 1337}) if dst_port is not None else None,
            is_external_to_internal=(not src_private and bool(dst_private)) if (src_private is not None and dst_private is not None) else None,
        ),
        process=ProcessFeatures(
            process_name=norm_event_json.get("process"),
            has_encoded_command=("-encodedcommand" in cmd.lower() or " -enc " in cmd.lower()) if cmd else None,
            command_line_length=len(cmd) if cmd is not None else None,
            parent_child_suspicious=(meta.get("parent_process") == "cmd.exe" and norm_event_json.get("process") == "powershell.exe") if meta.get("parent_process") else None,
            is_lolbin=(norm_event_json.get("process") in {"powershell.exe", "certutil.exe"}) if norm_event_json.get("process") else None,
        ),
        file=FileFeatures(
            has_hash=bool(norm_event_json.get("file_hash") or meta.get("hashes")),
            file_extension=ext,
        ),
        dns=DnsFeatures(
            domain_length=len(domain) if domain else None,
            subdomain_count=(domain.count(".") if domain else None),
            tld=(domain.rsplit(".", 1)[-1] if domain and "." in domain else None),
        ),
        temporal=TemporalFeatures(
            hour_of_day=dt.hour,
            day_of_week=dt.weekday(),
            is_business_hours=(9 <= dt.hour <= 17),
        ),
    )


def test_section_2d_and_2f_live_postgresql_round_trips_and_feature_readiness(live_pg_day35) -> None:
    run_tag = uuid4().hex[:8]
    now = datetime.now(timezone.utc)
    now_iso = _utc_now_ms(0)
    ev_ts = (now - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"

    sysmon_raw = _sysmon_xml(
        "1",
        time_created=ev_ts,
        computer=f"wkst-{run_tag}.corp.local",
        event_record_id=f"99{run_tag[:4]}",
        data={
            "User": "CORP\\secanalyst",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": f"powershell.exe -EncodedCommand SQBFAFgA --password=LivePgSysmon_{run_tag}",
            "ParentImage": r"C:\Windows\System32\cmd.exe",
            "ParentCommandLine": f"cmd.exe /c run.bat --api-key=ParentPgKey_{run_tag}",
            "ProcessId": "6123",
            "ParentProcessId": "2100",
            "Hashes": f"SHA256={'a' * 64}",
        },
    )
    suricata_raw = json.dumps(
        {
            "timestamp": ev_ts,
            "event_type": "alert",
            "host": f"sur-{run_tag}",
            "src_ip": "93.184.216.34",
            "dest_ip": "10.0.1.50",
            "src_port": 44444,
            "dest_port": 443,
            "proto": "TCP",
            "flow_id": f"88{run_tag}",
            "alert": {"severity": 1, "signature": "ET EXPLOIT Live Verify"},
            "http": {"hostname": f"c2-{run_tag}.invalid", "headers": {"Authorization": f"Bearer SurSec_{run_tag}"}},
        }
    )
    zeek_dns_raw = _zeek_tsv(
        ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "answers"],
        [f"{now.timestamp() - 8:.3f}", f"Z{run_tag}", "10.0.1.15", "53123", "198.51.100.53", "53", "udp", f"SUB.D35-{run_tag}.INVALID.", "A", "203.0.113.8"],
        types=["time", "string", "addr", "port", "addr", "port", "enum", "string", "string", "vector[string]"],
        path="dns",
    )
    win_raw = _win_auth_xml(
        "4625",
        time_created=ev_ts,
        computer=f"dc-{run_tag}.corp.local",
        event_record_id=f"77{run_tag[:4]}",
        data={"TargetUserName": "CORP\\TargetOps", "IpAddress": "198.51.100.88", "IpPort": "52000", "LogonType": "10"},
    )
    linux_sudo_raw = (
        f"{ev_ts} bastion-{run_tag} sudo[735]: alice : TTY=pts/0 ; PWD=/srv/app ; USER=root ; "
        f"COMMAND=/usr/bin/mysql -u ops -p SudoShortPg_{run_tag} --token=SudoTokPg_{run_tag}"
    )

    sensor_base = f"{_DAY35_SENSOR_PREFIX}{run_tag}"
    samples = [
        ("sysmon", sysmon_raw, f"{sensor_base}-sysmon", ("LivePgSysmon_", "ParentPgKey_")),
        ("suricata", suricata_raw, f"{sensor_base}-suricata", (f"SurSec_{run_tag}",)),
        ("zeek", zeek_dns_raw, f"{sensor_base}-zeek", ()),
        ("windows_event_log", win_raw, f"{sensor_base}-win", ()),
        ("auth", linux_sudo_raw, f"{sensor_base}-auth", (f"SudoShortPg_{run_tag}", f"SudoTokPg_{run_tag}")),
    ]

    ingested_results: Dict[str, Dict[str, Any]] = {}
    retrieved_details: List[Dict[str, Any]] = []

    with TestClient(app, raise_server_exceptions=False) as client:
        for src, payload, sensor_id, secrets in samples:
            env = _make_pranjal_envelope(src, payload, sensor_id=sensor_id, ingest_time=now_iso)
            resp = client.post("/api/v1/events/ingest", json=env)
            assert resp.status_code == 201, f"Failed ingest for {src}: {resp.text}"
            body = resp.json()
            assert body["normalization_status"] == "normalized"
            assert body["possible_duplicate"] is False
            assert body["event_id"] is not None
            ingested_results[src] = {"env": env, "resp": body, "secrets": secrets}

            detail = client.get(f"/api/v1/events/normalized/{body['event_id']}")
            assert detail.status_code == 200
            detail_json = detail.json()
            assert detail_json["metadata"]["pipeline_version"] == "0.2.1"
            for secret in secrets:
                assert secret not in (detail_json.get("command_line") or "")
                assert secret not in json.dumps(detail_json["metadata"])
            retrieved_details.append(detail_json)

        # Duplicate raw_hash -> 2nd delivery succeeds with possible_duplicate == True
        dup_env = _make_pranjal_envelope("sysmon", sysmon_raw, sensor_id=f"{sensor_base}-sysmon-dup", ingest_time=now_iso)
        r_dup = client.post("/api/v1/events/ingest", json=dup_env)
        assert r_dup.status_code == 201
        assert r_dup.json()["possible_duplicate"] is True
        d_dup = client.get(f"/api/v1/events/normalized/{r_dup.json()['event_id']}").json()
        assert d_dup["metadata"]["possible_duplicate"] is True

        # Duplicate ingestion_id -> HTTP 409 conflict without mutating row 1
        r_dup_id = client.post("/api/v1/events/ingest", json=ingested_results["sysmon"]["env"])
        assert r_dup_id.status_code == 409

        # Unsupported sources (auditd + Zeek x509) persist RawEventEnvelope + unsupported outcome with event_id=None
        r_aud = client.post(
            "/api/v1/events/ingest",
            json=_make_pranjal_envelope("auditd", f"type=SYSCALL msg=audit(1): a={run_tag}", sensor_id=f"{sensor_base}-aud", ingest_time=now_iso),
        )
        assert r_aud.status_code == 201
        assert r_aud.json()["normalization_status"] == "unsupported"
        assert r_aud.json()["event_id"] is None

        r_x509 = client.post(
            "/api/v1/events/ingest",
            json=_make_pranjal_envelope(
                "zeek",
                _zeek_tsv(["ts", "id", "certificate.subject"], ["1796378400.0", f"X{run_tag}", "CN=test"], path="x509"),
                sensor_id=f"{sensor_base}-x509",
                ingest_time=now_iso,
            ),
        )
        assert r_x509.status_code == 201
        assert r_x509.json()["normalization_status"] == "unsupported"
        assert r_x509.json()["event_id"] is None

        # Failed validation event (Suricata missing timestamp) preserves RawEventEnvelope & stores failed outcome
        r_fail = client.post(
            "/api/v1/events/ingest",
            json=_make_pranjal_envelope(
                "suricata",
                json.dumps({"event_type": "alert", "host": f"bad-{run_tag}", "alert": {"severity": 2}}),
                sensor_id=f"{sensor_base}-fail",
                ingest_time=now_iso,
            ),
        )
        assert r_fail.status_code == 201
        assert r_fail.json()["normalization_status"] == "failed"
        assert r_fail.json()["event_id"] is None

        # Retrieval endpoint search/filter verification
        list_resp = client.get("/api/v1/events/normalized", params={"source_type": "windows_event_log", "host": f"dc-{run_tag}.corp.local"})
        assert list_resp.status_code == 200
        assert any(item["event_id"] == ingested_results["windows_event_log"]["resp"]["event_id"] for item in list_resp.json()["items"])

    # Direct PostgreSQL table verification (raw_event_envelopes vs normalized_events consistency)
    async def _verify_direct_pg() -> None:
        engine, factory = _make_pg_session_factory()
        try:
            async with factory() as session:
                for src, info in ingested_results.items():
                    ing_id = info["env"]["ingestion_id"]
                    ev_id = info["resp"]["event_id"]
                    raw_row = await session.scalar(select(RawEventEnvelope).where(RawEventEnvelope.ingestion_id == ing_id))
                    norm_row = await session.scalar(select(NormalizedEvent).where(NormalizedEvent.event_id == ev_id))
                    assert raw_row is not None and norm_row is not None
                    assert raw_row.raw_payload == info["env"]["raw_payload"]
                    assert norm_row.raw_envelope_id == raw_row.id
                    assert norm_row.event_metadata["pipeline_version"] == "0.2.1"
                    for secret in info["secrets"]:
                        assert secret in raw_row.raw_payload  # Forensic verbatim evidence preserved
                        assert secret not in (norm_row.command_line or "")
                        assert secret not in json.dumps(norm_row.event_metadata)

                # Confirm linux sudo working_directory persisted in real PG JSONB
                sudo_norm = await session.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == ingested_results["auth"]["resp"]["event_id"])
                )
                assert sudo_norm.event_metadata["source_fields"]["working_directory"] == "/srv/app"

                # Confirm failed/unsupported rows have NULL event_id & NULL event_timestamp in PG
                for sid in (f"{sensor_base}-aud", f"{sensor_base}-x509", f"{sensor_base}-fail"):
                    n_row = await session.scalar(select(NormalizedEvent).where(NormalizedEvent.sensor_id == sid))
                    assert n_row is not None
                    assert n_row.event_id is None
                    assert n_row.event_timestamp is None
        finally:
            await engine.dispose()

    asyncio.run(_verify_direct_pg())

    # Section 2.F: Validate live PG retrieved outputs satisfy Week 6 EventFeatures schema contracts
    features_by_source: Dict[str, EventFeatures] = {}
    for detail_json in retrieved_details:
        feats = _build_compatibility_features_snapshot(detail_json)
        features_by_source[detail_json["source_type"]] = feats

    assert features_by_source["sysmon"].process.has_encoded_command is True
    assert features_by_source["sysmon"].process.is_lolbin is True
    assert features_by_source["sysmon"].process.parent_child_suspicious is True
    assert features_by_source["sysmon"].file.has_hash is True
    assert features_by_source["sysmon"].file.file_extension == ".exe"
    assert features_by_source["suricata"].network.is_external_to_internal is True
    assert features_by_source["zeek"].dns.tld == "invalid"
    assert features_by_source["zeek"].dns.subdomain_count == 2
    assert features_by_source["windows_event_log"].categorical.event_type == "auth.failure"
    assert features_by_source["auth"].temporal.hour_of_day is not None


# ---------------------------------------------------------------------------
# Section 2.E — Failure Isolation & Kafka/DLQ Routing Compatibility
# ---------------------------------------------------------------------------


def test_section_2e_failure_isolation_and_dlq_routing_compatibility() -> None:
    # 1. Raw topic contracts include windows_event_log -> autosoc.raw.auth
    assert resolve_raw_topic("sysmon") == KafkaTopic.RAW_SYSMON
    assert resolve_raw_topic("zeek") == KafkaTopic.RAW_ZEEK
    assert resolve_raw_topic("suricata") == KafkaTopic.RAW_SURICATA
    assert resolve_raw_topic("auth") == KafkaTopic.RAW_AUTH
    assert resolve_raw_topic("windows_event_log") == KafkaTopic.RAW_AUTH
    assert resolve_raw_topic("auditd") == KafkaTopic.UNSUPPORTED
    assert resolve_raw_topic("osquery") == KafkaTopic.UNSUPPORTED
    assert resolve_raw_topic("custom") == KafkaTopic.UNSUPPORTED

    # 2. Direct resolve_failure_route checks across all 4 DLQ topics
    dlq_ing = resolve_failure_route(
        stage=PipelineFailureStage.INGESTION,
        error_category="missing_required_field",
        error_summary="Missing field",
        raw_payload="secret-raw",
        source_type="suricata",
        retryable=False,
    )
    assert dlq_ing.target_topic == KafkaTopic.ERRORS_INGESTION
    assert dlq_ing.failure_disposition == FailureDisposition.TERMINAL

    dlq_parse = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="malformed_payload",
        error_summary="Bad XML",
        raw_payload="<Event>",
        source_type="sysmon",
    )
    assert dlq_parse.target_topic == KafkaTopic.ERRORS_PARSE

    dlq_val = resolve_failure_route(
        stage=PipelineFailureStage.VALIDATION,
        error_category="invalid_schema_type",
        error_summary="Missing timestamp",
        raw_payload="{}",
        source_type="suricata",
    )
    assert dlq_val.target_topic == KafkaTopic.ERRORS_VALIDATION

    dlq_unsup = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="unsupported_source_type",
        error_summary="Unsupported",
        raw_payload="raw",
        source_type="auditd",
    )
    assert dlq_unsup.target_topic == KafkaTopic.UNSUPPORTED

    # 3. End-to-end KafkaIngestionBridge failure isolation check
    async def _run_bridge_cases() -> None:
        producer = RecordingKafkaProducer()
        session_factory, mem_session = _make_memory_session_factory()
        bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            session_factory=session_factory,
        )
        consumer = FakeKafkaConsumer()

        # Envelope error -> errors.ingestion
        res_ing = await bridge.process_message(
            FakeKafkaMessage(topic=KafkaTopic.RAW_SURICATA.value, value=b'{"source_type": "suricata"}'),
            consumer=consumer,
        )
        assert res_ing.dlq_topic == KafkaTopic.ERRORS_INGESTION.value

        # Parse failures across Sysmon XML, Windows EventLog XML, Linux cron syslog -> errors.parse
        for src, topic, bad_raw in (
            ("sysmon", KafkaTopic.RAW_SYSMON.value, "<Event><BrokenAttr=--token=ParseSecret!"),
            ("windows_event_log", KafkaTopic.RAW_AUTH.value, "<Event><System/></Event>"),
            ("auth", KafkaTopic.RAW_AUTH.value, "2026-12-04T10:00:00Z h1 cron[9]: (root) CMD (/bin/ls)"),
        ):
            r_p = await bridge.process_message(
                FakeKafkaMessage(
                    topic=topic,
                    value=json.dumps(_make_pranjal_envelope(src, bad_raw)).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_p.dlq_topic == KafkaTopic.ERRORS_PARSE.value

        # Validation failure -> errors.validation
        r_v = await bridge.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps(_make_pranjal_envelope("suricata", json.dumps({"event_type": "alert", "alert": {"severity": 2}}))).encode("utf-8"),
            ),
            consumer=consumer,
        )
        assert r_v.dlq_topic == KafkaTopic.ERRORS_VALIDATION.value

        # Unsupported routes -> autosoc.unsupported (custom, auditd, zeek x509, win 4688)
        for src, topic, payload in (
            ("custom", KafkaTopic.UNSUPPORTED.value, "custom"),
            ("auditd", KafkaTopic.UNSUPPORTED.value, "type=SYSCALL msg=audit(1): pid=1"),
            ("zeek", KafkaTopic.RAW_ZEEK.value, _zeek_tsv(["ts", "id"], ["1796378400.0", "X1"], path="x509")),
            ("windows_event_log", KafkaTopic.RAW_AUTH.value, _win_auth_xml("4688")),
        ):
            r_u = await bridge.process_message(
                FakeKafkaMessage(
                    topic=topic,
                    value=json.dumps(_make_pranjal_envelope(src, payload)).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_u.dlq_topic == KafkaTopic.UNSUPPORTED.value

        # Ensure zero accepted NormalizedSecurityEvent rows created from any failure class
        assert all(row.event_id is None for row in mem_session.normalized_rows)
        # Ensure error_summary on Parse DLQ never leaks secrets from raw payload
        parse_dlqs = [p["value"] for p in producer.produced if p["topic"] == KafkaTopic.ERRORS_PARSE.value]
        assert all("ParseSecret!" not in item["error_summary"] for item in parse_dlqs)

    asyncio.run(_run_bridge_cases())


# ===========================================================================
# PART III — Central Integration Reconciliation: Zeek DLQ Routing (Day 35)
# ===========================================================================


def test_day35_integration_zeek_parse_vs_validation_dlq_classification() -> None:
    """
    Verify both deterministic bridge and Stage-1/Stage-2 error routing for Zeek TSV,
    Zeek JSON, genuine Zeek validation errors, Sysmon/Suricata, and unsupported paths.
    """
    async def _run() -> None:
        producer = RecordingKafkaProducer()
        session_factory, mem_session = _make_memory_session_factory()
        bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            session_factory=session_factory,
        )
        consumer = FakeKafkaConsumer()

        # 1. Zeek TSV parser failures (Stage 2) -> MUST route to autosoc.errors.parse
        zeek_tsv_parse_cases = [
            _zeek_tsv(["ts", "uid", "qtype_name"], ["1796378400.0", "CD1", "A"], path="dns"),  # missing query
            _zeek_tsv(["ts", "uid", "query", "conn_state"], ["1796378400.0", "CD2", "a.invalid", "S0"], path="dns"),  # incompatible field
            _zeek_tsv(["uid", "method", "uri"], ["CH1", "GET", "/"], path="http"),  # missing ts
            _zeek_tsv(["ts", "uid", "method", "query"], ["1796378400.0", "CH2", "GET", "bad.invalid"], path="http"),  # incompatible field
            _zeek_tsv(["ts", "uid", "server_name", "status_code"], ["1796378400.0", "CS1", "bad.invalid", "notanint"], path="ssl"),
            _zeek_tsv(["ts", "uid", "method"], ["1796378400.0", "CH3"], path="http"),  # column count mismatch
        ]
        for bad_tsv in zeek_tsv_parse_cases:
            out = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_ZEEK.value,
                    value=json.dumps(_make_pranjal_envelope("zeek", bad_tsv)).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert out.dlq_topic == KafkaTopic.ERRORS_PARSE.value, f"Expected errors.parse for TSV, got {out}"

        # 2. Zeek JSON parser failures (Stage 1 & Stage 2) -> MUST route to autosoc.errors.parse
        zeek_json_parse_cases = [
            json.dumps({"log_format": "csv", "ts": 1796378400.0, "uid": "CJ1", "query": "a.invalid"}),  # Stage 2 invalid log_format
            json.dumps({"_path": 123, "ts": 1796378400.0}),  # Stage 2 non-string _path
            json.dumps({"_path": "dns", "log_type": "conn", "ts": 1796378400.0}),  # Stage 2 conflicting _path/log_type
            "{broken-zeek-json",  # Stage 1 malformed JSON
            "[1, 2, 3]",  # Stage 1 non-object JSON
        ]
        for bad_json in zeek_json_parse_cases:
            out = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_ZEEK.value,
                    value=json.dumps(_make_pranjal_envelope("zeek", bad_json)).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert out.dlq_topic == KafkaTopic.ERRORS_PARSE.value, f"Expected errors.parse for JSON {bad_json!r}, got {out}"

        # 3. Negative tests: genuine Zeek validation failures MUST remain autosoc.errors.validation
        zeek_validation_cases = [
            json.dumps({"conn_state": "S0", "proto": "tcp", "id.orig_h": "10.0.0.1"}),  # valid JSON missing 'ts'
            _zeek_tsv(
                ["ts", "uid", "method", "uri"],
                ["not-a-timestamp", "CHVAL1", "GET", "/"],
                path="http",
            ),  # valid http.log TSV structure, invalid timestamp in Stage 2 normalizer validation
        ]
        for bad_val in zeek_validation_cases:
            out = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_ZEEK.value,
                    value=json.dumps(_make_pranjal_envelope("zeek", bad_val)).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert out.dlq_topic == KafkaTopic.ERRORS_VALIDATION.value, f"Expected errors.validation for {bad_val!r}, got {out}"

        # 4. Preserve existing Day 24/25 unsupported disposition behavior (x509 & conn.log non-conn columns)
        for unsup_tsv in (
            _zeek_tsv(["ts", "id", "certificate.subject"], ["1796378400.0", "FX1", "CN=test"], path="x509"),
            _zeek_tsv(["ts", "uid", "query"], ["1796378400.0", "C1", "q.invalid"], path="conn"),
        ):
            out_u = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_ZEEK.value,
                    value=json.dumps(_make_pranjal_envelope("zeek", unsup_tsv)).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert out_u.dlq_topic == KafkaTopic.UNSUPPORTED.value

        # 5. Preserve Sysmon parse failure & Suricata parse/validation failure routing
        out_sys = await bridge.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_SYSMON.value,
                value=json.dumps(_make_pranjal_envelope("sysmon", "<Event><BadXml")).encode("utf-8"),
            ),
            consumer=consumer,
        )
        assert out_sys.dlq_topic == KafkaTopic.ERRORS_PARSE.value

        out_sur_parse = await bridge.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps(_make_pranjal_envelope("suricata", "{not-json")).encode("utf-8"),
            ),
            consumer=consumer,
        )
        assert out_sur_parse.dlq_topic == KafkaTopic.ERRORS_PARSE.value

        out_sur_val = await bridge.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps(_make_pranjal_envelope("suricata", json.dumps({"event_type": "alert"}))).encode("utf-8"),
            ),
            consumer=consumer,
        )
        assert out_sur_val.dlq_topic == KafkaTopic.ERRORS_VALIDATION.value

        assert all(row.event_id is None for row in mem_session.normalized_rows)

    asyncio.run(_run())


def test_day35_live_kafka_zeek_dlq_routing_parse_vs_validation() -> None:
    """
    Live multi-container Kafka + PostgreSQL + Redis verification confirming Stage-2
    Zeek TSV and Zeek JSON parser failures publish to live `autosoc.errors.parse`
    while genuine Zeek validation failures publish to live `autosoc.errors.validation`.
    """
    async def _run() -> None:
        await _ensure_live_schema_or_skip()
        live_kafka = KafkaService()
        await live_kafka.connect()
        if live_kafka.admin is None or not await live_kafka.check_health():
            await live_kafka.close()
            pytest.skip("Live Kafka broker unavailable for Day 35 Zeek DLQ test")

        live_redis = RedisService()
        await live_redis.connect()
        if live_redis.client is None:
            await live_kafka.close()
            await live_redis.close()
            pytest.skip("Live Redis unavailable for Day 35 Zeek DLQ test")

        await _cleanup_dj_day35_pg()
        pg_eng, pg_fac = _make_pg_factory()
        raw_consumer = None
        dlq_consumer = None
        created_hashes: List[str] = []

        try:
            await live_kafka.ensure_topics(
                [
                    KafkaTopic.RAW_ZEEK.value,
                    KafkaTopic.ERRORS_PARSE.value,
                    KafkaTopic.ERRORS_VALIDATION.value,
                ],
                timeout_seconds=10.0,
            )
            raw_consumer = await asyncio.to_thread(
                live_kafka.create_consumer,
                group_id=f"day35-zeek-raw-{uuid4().hex[:8]}",
                auto_offset_reset="latest",
            )
            dlq_consumer = await asyncio.to_thread(
                live_kafka.create_consumer,
                group_id=f"day35-zeek-dlq-{uuid4().hex[:8]}",
                auto_offset_reset="latest",
            )
            await _subscribe_at_latest(raw_consumer, [KafkaTopic.RAW_ZEEK.value])
            await _subscribe_at_latest(
                dlq_consumer,
                [KafkaTopic.ERRORS_PARSE.value, KafkaTopic.ERRORS_VALIDATION.value],
            )

            now_iso = _iso_utc()
            zeek_tsv_parse_env = _make_dj_envelope(
                source_type="zeek",
                sensor_suffix="zeek-tsv-parse",
                ingest_time=now_iso,
                raw_payload=_zeek_tsv(["uid", "method", "uri"], ["ZH1", "GET", "/login"], path="http"),
            )
            zeek_json_parse_env = _make_dj_envelope(
                source_type="zeek",
                sensor_suffix="zeek-json-parse",
                ingest_time=now_iso,
                raw_payload=json.dumps({"log_format": "zeek_tsv", "ts": 1796378400.0, "uid": "ZJ1"}),
            )
            zeek_val_env = _make_dj_envelope(
                source_type="zeek",
                sensor_suffix="zeek-val",
                ingest_time=now_iso,
                raw_payload=json.dumps({"conn_state": "S0", "proto": "tcp", "id.orig_h": "10.0.0.88"}),
            )
            for env_item in (zeek_tsv_parse_env, zeek_json_parse_env, zeek_val_env):
                created_hashes.append(env_item["raw_hash"])
                await live_kafka.publish_raw_envelope(_make_raw_contract(env_item))

            bridge = KafkaIngestionBridge(
                kafka=live_kafka,
                ingestion_service=IngestionService(dedup_cache=live_redis),
                session_factory=pg_fac,
                max_retries=1,
            )
            expected_routes = {
                zeek_tsv_parse_env["ingestion_id"]: KafkaTopic.ERRORS_PARSE.value,
                zeek_json_parse_env["ingestion_id"]: KafkaTopic.ERRORS_PARSE.value,
                zeek_val_env["ingestion_id"]: KafkaTopic.ERRORS_VALIDATION.value,
            }
            observed_routes: Dict[str, str] = {}
            for _ in range(40):
                if len(observed_routes) == len(expected_routes):
                    break
                msg = await asyncio.to_thread(raw_consumer.poll, 0.5)
                if msg is None or msg.error() is not None:
                    continue
                out = await bridge.process_message(msg, consumer=raw_consumer)
                if out.ingestion_id in expected_routes:
                    observed_routes[out.ingestion_id] = out.dlq_topic or ""
            assert observed_routes == expected_routes

            dlq_records: Dict[str, Dict[str, Any]] = {}
            for _ in range(40):
                if len(dlq_records) == len(expected_routes):
                    break
                dmsg = await asyncio.to_thread(dlq_consumer.poll, 0.5)
                if dmsg is None or dmsg.error() is not None:
                    continue
                payload = json.loads(dmsg.value().decode("utf-8"))
                ing_id = payload.get("correlation", {}).get("ingestion_id")
                if ing_id in expected_routes:
                    dlq_records[ing_id] = {
                        "broker_topic": dmsg.topic(),
                        "target_topic": payload.get("target_topic"),
                        "failure_stage": payload.get("failure_stage"),
                    }

            assert dlq_records == {
                zeek_tsv_parse_env["ingestion_id"]: {
                    "broker_topic": KafkaTopic.ERRORS_PARSE.value,
                    "target_topic": KafkaTopic.ERRORS_PARSE.value,
                    "failure_stage": PipelineFailureStage.PARSE.value,
                },
                zeek_json_parse_env["ingestion_id"]: {
                    "broker_topic": KafkaTopic.ERRORS_PARSE.value,
                    "target_topic": KafkaTopic.ERRORS_PARSE.value,
                    "failure_stage": PipelineFailureStage.PARSE.value,
                },
                zeek_val_env["ingestion_id"]: {
                    "broker_topic": KafkaTopic.ERRORS_VALIDATION.value,
                    "target_topic": KafkaTopic.ERRORS_VALIDATION.value,
                    "failure_stage": PipelineFailureStage.VALIDATION.value,
                },
            }
        finally:
            for c in (raw_consumer, dlq_consumer):
                if c is not None:
                    try:
                        await asyncio.to_thread(c.close)
                    except Exception:
                        pass
            if live_redis.client is not None:
                for h in created_hashes:
                    try:
                        await live_redis.client.delete(build_raw_hash_dedup_key(h))
                    except Exception:
                        pass
            await live_redis.close()
            await live_kafka.close()
            await pg_eng.dispose()
            global_db_engine.sync_engine.dispose(close=False)
            await _cleanup_dj_day35_pg()

    asyncio.run(_run())
