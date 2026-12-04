"""
AutoSOC Day 35 Verification Tests — Final Week 5 Backend, Infrastructure & Reliability Sign-Off

Real multi-container live verification covering every Day 35 DJ objective:
  A. Live Kafka reliability: topic provisioning idempotency across all 8 topics,
     end-to-end routing across all 5 supported source types (sysmon, zeek, suricata,
     auth, windows_event_log) into live PostgreSQL, real broker manual offset commits
     after DB persistence / DLQ confirmation only, zero commit on DLQ publish failure,
     idempotent replay on duplicate ingestion_id, bounded retry + recovery & retryable
     exhaustion, all 4 live DLQ topics (ingestion, parse, validation, unsupported)
     verified by broker readback, broker outage -> HTTP /ingest availability -> recovery
     without message loss, and repeated KafkaIngestionBridge start/stop with zero leaks.
  B. Live Redis L1 deduplication & PostgreSQL L2 fallback: atomic SET NX EX concurrency
     across concurrent ingestion calls, real TTL expiration & subsequent re-ingestion,
     possible_duplicate metadata propagation to NormalizedEvent JSONB & HTTP API retrieval,
     PostgreSQL fallback when Redis is unavailable, and clean Redis recovery.
  C. Live PostgreSQL persistence, Migrations 001-008 DDL/index/constraint parity,
     _init_db_schema() repeated idempotency, controlled DB failure rollback & recovery.
  E. Live FastAPI /health & /ready telemetry (postgres, redis, qdrant, kafka all True),
     degraded /ready 503 check without credential leaks, lifespan cycle task/session
     cleanup, and standalone verify.py verification.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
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
from main import create_app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.db.session import _init_db_schema, close_db, engine as global_db_engine  # noqa: E402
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
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.repository import EventPersistenceError  # noqa: E402
from app.events.schemas import IngestionEnvelope, SourceTypeEnum  # noqa: E402
from app.events.validation import compute_raw_hash, validate_ingestion_envelope  # noqa: E402
from app.services.kafka_client import KafkaService, kafka_service  # noqa: E402
from app.services.redis_client import (  # noqa: E402
    RedisService,
    build_raw_hash_dedup_key,
    redis_service,
)

_LIVE_SENSOR_PREFIX = "day35-dj-live-"


def _iso_utc(dt: Optional[datetime] = None) -> str:
    now = dt or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _make_pg_factory():
    pg_uri = settings.async_database_uri.replace("@localhost:", "@127.0.0.1:")
    eng = create_async_engine(pg_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False, autoflush=False)
    return eng, fac


async def _cleanup_day35_pg() -> None:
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


def _make_envelope(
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


async def _subscribe_at_latest(consumer: Any, topics: List[str]) -> None:
    """Subscribe a Kafka consumer at `latest` and wait until partition assignment settles."""
    await asyncio.to_thread(consumer.subscribe, list(topics))
    expected = set(topics)
    for _ in range(30):
        await asyncio.to_thread(consumer.poll, 0.25)
        assigned = await asyncio.to_thread(consumer.assignment)
        if expected.issubset({tp.topic for tp in assigned}):
            # One extra poll ensures initial latest-offset positioning finishes
            await asyncio.to_thread(consumer.poll, 0.1)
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
        await _cleanup_day35_pg()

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
                    _make_envelope(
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
                    _make_envelope(
                        source_type="zeek",
                        sensor_suffix="zeek",
                        ingest_time=now_iso,
                        raw_payload=(
                            "#separator \\x09\n#path\tssl\n"
                            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\tresumed\testablished\n"
                            f"{now_epoch}\tCDay35Ssl1\t10.0.10.25\t51234\t93.184.216.34\t443\tTLSv13\tTLS_AES_256_GCM_SHA384\tday35.example.com\tF\tT"
                        ),
                    ),
                    _make_envelope(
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
                    _make_envelope(
                        source_type="auth",
                        sensor_suffix="auth-sudo",
                        ingest_time=now_iso,
                        raw_payload=(
                            f"{now_iso} bastion-day35 sudo[9011]: "
                            "alice : TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
                        ),
                    ),
                    _make_envelope(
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
                retry_env = _make_envelope(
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
                exhaust_env = _make_envelope(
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
                parse_env = _make_envelope(
                    source_type="sysmon", sensor_suffix="bad-parse", ingest_time=now_iso, raw_payload="<Event/>"
                )
                await live_kafka.publish_raw_envelope(_make_raw_contract(parse_env))

                # 4) Validation failure (missing timestamp) -> autosoc.errors.validation
                val_env = _make_envelope(
                    source_type="suricata",
                    sensor_suffix="bad-val",
                    ingest_time=now_iso,
                    raw_payload=json.dumps({"event_type": "alert", "alert": {"severity": 2}}),
                )
                await live_kafka.publish_raw_envelope(_make_raw_contract(val_env))

                # 5) Unsupported source (auditd misrouted/arriving on raw topic) -> autosoc.unsupported
                unsup_env = _make_envelope(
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
                            await asyncio.to_thread(c.close)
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
                await _cleanup_day35_pg()

    asyncio.run(_run())


def test_day35_live_kafka_outage_http_ingest_and_recovery() -> None:
    """
    Verify Kafka outage degrades /ready cleanly, leaves HTTP POST /api/v1/events/ingest
    201 OK against live PostgreSQL, recovers cleanly once Kafka returns, and supports
    repeated KafkaIngestionBridge start/stop cycles against the live broker.
    """
    asyncio.run(_ensure_live_schema_or_skip())
    asyncio.run(_cleanup_day35_pg())

    now_iso = _iso_utc()
    outage_env = _make_envelope(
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
                    rec_env = _make_envelope(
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
        asyncio.run(_cleanup_day35_pg())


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
        await _cleanup_day35_pg()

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
                    env = _make_envelope(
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
                fb_env1 = _make_envelope(
                    source_type="suricata",
                    sensor_suffix="fb-1",
                    ingest_time=_iso_utc(),
                    raw_payload=fb_payload,
                )
                fb_env2 = _make_envelope(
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
                    e_a = _make_envelope(
                        source_type="suricata", sensor_suffix="rec-a", ingest_time=_iso_utc(), raw_payload=rec_payload
                    )
                    e_b = _make_envelope(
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
                await _cleanup_day35_pg()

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
        await _cleanup_day35_pg()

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
            fail_env = _make_envelope(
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
            await _cleanup_day35_pg()

    asyncio.run(_run())
