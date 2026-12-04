"""
AutoSOC Day 34 Tests — Redis Level-1 Dedup Cache & Kafka Runtime Ingestion / DLQ Bridge

Verification is cleanly separated into two tiers:
  Tier 1 — Unit & Mocked Infrastructure Tests (deterministic, offline-safe):
    - Task A: Redis key builders, atomic SET NX EX semantics, distinct source_event_id
      namespace, TTL expiry, concurrent dedup race safety, Redis outage/timeout/recovery
      graceful degradation, PostgreSQL fallback, possible_duplicate metadata propagation,
      and Day 34 configuration validation.
    - Task B: Kafka producer/consumer manual offset commit enforcement, valid consumption,
      all four DLQ topics (ingestion, parse, validation, unsupported), retryable vs
      terminal failure routing, bounded retry exhaustion, producer failure (no commit),
      idempotent replay on DuplicateIngestionIdError, lifecycle start/stop without leaks,
      HTTP /ingest compatibility during Kafka outage, and zero raw payload log leakage.

  Tier 2 — Real Live Container Infrastructure Tests (actual Redis, Kafka & PostgreSQL):
    - Live Redis (127.0.0.1:6379): atomic SET NX EX, real TTL expiration, concurrent
      race check, and distinct raw_hash / source_event_id keys.
    - Live Kafka (127.0.0.1:9092) + PostgreSQL + Redis: real broker produce/consume with
      manual commit -> PostgreSQL persistence, plus real DLQ publication verification.
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import app  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.core.diagnostics import ErrorCategory  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import (  # noqa: E402
    KafkaIngestionBridge,
    RAW_INGESTION_TOPICS,
)
from app.events.kafka_contract import (  # noqa: E402
    FailureDisposition,
    KafkaCorrelationMetadata,
    KafkaTopic,
    PipelineFailureStage,
    RawKafkaMessageContract,
    build_kafka_message_key,
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.repository import EventPersistenceError, persist_raw_envelope  # noqa: E402
from app.events.schemas import IngestionEnvelope, SourceTypeEnum  # noqa: E402
from app.events.validation import MAX_RAW_PAYLOAD_BYTES, compute_raw_hash  # noqa: E402
from app.services.kafka_client import KafkaPublishError, KafkaService  # noqa: E402
from app.services.redis_client import (  # noqa: E402
    RedisService,
    build_raw_hash_dedup_key,
    build_source_event_dedup_key,
)
from tests.test_normalization_foundation import InMemoryDay7Session  # noqa: E402

_LIVE_SENSOR_PREFIX = "day34-dj-live-"


# ---------------------------------------------------------------------------
# Deterministic Mock Infrastructure Doubles
# ---------------------------------------------------------------------------


class FakeAtomicRedisClient:
    """In-memory async Redis double supporting atomic SET NX EX with injectable clock."""

    def __init__(self, *, clock=None) -> None:
        self._store: Dict[str, tuple[str, float]] = {}
        self._now = clock or (lambda: self._clock_val)
        self._clock_val = 1000.0
        self.set_calls: List[tuple[str, Any, Any]] = []

    def advance(self, seconds: float) -> None:
        self._clock_val += seconds

    async def set(
        self, key: str, value: str, *, ex: Optional[int] = None, nx: bool = False
    ) -> Optional[bool]:
        self.set_calls.append((key, ex, nx))
        now = float(self._now())
        existing = self._store.get(key)
        if existing is not None and existing[1] <= now:
            self._store.pop(key, None)
            existing = None
        if nx and existing is not None:
            return None
        expires_at = now + float(ex if ex is not None else 300)
        self._store[key] = (value, expires_at)
        return True

    async def aclose(self) -> None:
        return None


class FakeKafkaMessage:
    def __init__(
        self,
        *,
        topic: str,
        value: Any,
        key: bytes = b"k",
        headers: Optional[List[tuple[str, bytes]]] = None,
        err: Any = None,
    ) -> None:
        self._topic = topic
        self._value = value
        self._key = key
        self._headers = headers or []
        self._err = err

    def topic(self) -> str:
        return self._topic

    def value(self) -> Any:
        return self._value

    def key(self) -> bytes:
        return self._key

    def headers(self) -> List[tuple[str, bytes]]:
        return list(self._headers)

    def error(self) -> Any:
        return self._err


class FakeKafkaConsumer:
    def __init__(self, messages: Optional[List[FakeKafkaMessage]] = None) -> None:
        self._messages = list(messages or [])
        self.subscribed_topics: List[str] = []
        self.committed_messages: List[FakeKafkaMessage] = []
        self.closed = False

    def subscribe(self, topics: List[str]) -> None:
        self.subscribed_topics = list(topics)

    def poll(self, timeout: float = 0.5) -> Optional[FakeKafkaMessage]:
        if self._messages:
            return self._messages.pop(0)
        return None

    def commit(self, *, message: Any = None, asynchronous: bool = False) -> None:
        assert asynchronous is False
        self.committed_messages.append(message)

    def close(self) -> None:
        self.closed = True


class RecordingKafkaProducer:
    def __init__(self, *, fail_with: Any = None, remaining_on_flush: int = 0) -> None:
        self.produced: List[Dict[str, Any]] = []
        self.flushed = 0
        self._fail_with = fail_with
        self._remaining_on_flush = remaining_on_flush

    def produce(
        self,
        *,
        topic: str,
        key: bytes,
        value: bytes,
        headers: Any = None,
        on_delivery: Any = None,
    ) -> None:
        if self._fail_with is not None:
            if on_delivery is not None:
                on_delivery(self._fail_with, None)
            return
        self.produced.append(
            {
                "topic": topic,
                "key": key.decode("utf-8"),
                "value": json.loads(value.decode("utf-8")),
                "headers": {k: v.decode("utf-8") for k, v in (headers or [])},
            }
        )
        if on_delivery is not None:
            on_delivery(None, None)

    def flush(self, timeout: float = 5.0) -> int:
        self.flushed += 1
        return self._remaining_on_flush


def _iso_utc(dt: Optional[datetime] = None) -> str:
    now = dt or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _make_valid_envelope_dict(
    *,
    source_type: str = "suricata",
    raw_payload: Optional[str] = None,
    ingestion_id: Optional[str] = None,
    sensor_id: str = "sensor-day34-01",
    ingest_time: Optional[str] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    ts = _iso_utc(now)
    payload = (
        raw_payload
        if raw_payload is not None
        else json.dumps(
            {
                "timestamp": ts,
                "event_type": "alert",
                "host": "suricata-node-01",
                "src_ip": "10.0.0.5",
                "dest_ip": "198.51.100.20",
                "alert": {"severity": 2, "signature": "Test Day 34"},
            }
        )
    )
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time or ts,
        "raw_hash": compute_raw_hash(payload),
        "raw_payload": payload,
    }


def _make_memory_session_factory(shared_session: Optional[InMemoryDay7Session] = None):
    sess = shared_session or InMemoryDay7Session()

    @asynccontextmanager
    async def _factory():
        yield sess

    return _factory, sess


# ===========================================================================
# TIER 1 — Task A: Redis Level-1 Deduplication Cache Tests (Unit & Mocked)
# ===========================================================================


def test_task_a_day34_config_validation_and_redis_key_isolation() -> None:
    s = Settings(DEDUP_CACHE_TTL_SECONDS=600, KAFKA_CONSUMER_MAX_RETRIES=3)
    assert s.DEDUP_REDIS_ENABLED is True
    assert s.DEDUP_CACHE_TTL_SECONDS == 600
    assert s.KAFKA_CONSUMER_ENABLED is True
    assert s.KAFKA_CONSUMER_AUTO_OFFSET_RESET == "earliest"

    for bad_kwargs in (
        {"DEDUP_REDIS_ENABLED": "true"},
        {"KAFKA_CONSUMER_ENABLED": 1},
        {"DEDUP_CACHE_TTL_SECONDS": True},
        {"DEDUP_CACHE_TTL_SECONDS": 0},
        {"KAFKA_CONSUMER_MAX_RETRIES": True},
        {"KAFKA_CONSUMER_AUTO_OFFSET_RESET": "none"},
    ):
        with pytest.raises(ValueError):
            Settings(**bad_kwargs)

    # Canonical Redis key structure contains SHA-256 hex only, never raw payloads or secrets
    secret_raw = "curl --password=SecretNeverInRedisKey!"
    raw_hash = compute_raw_hash(secret_raw)
    raw_key = build_raw_hash_dedup_key(raw_hash)
    assert raw_key == f"autosoc:dedup:raw_hash:{raw_hash.split(':', 1)[1]}"
    assert "SecretNeverInRedisKey" not in raw_key

    src_key = build_source_event_dedup_key("sysmon", "secret-event-id-991")
    assert src_key.startswith("autosoc:dedup:source_event_id:sysmon:")
    assert "secret-event-id-991" not in src_key
    assert src_key != raw_key

    with pytest.raises(ValueError):
        build_raw_hash_dedup_key("not-a-sha256")


def test_task_a_atomic_raw_hash_source_event_id_ttl_and_concurrency() -> None:
    async def _run() -> None:
        fake_client = FakeAtomicRedisClient()
        redis_svc = RedisService()
        redis_svc.client = fake_client

        h1 = compute_raw_hash('{"event":"one"}')
        h2 = compute_raw_hash('{"event":"two"}')

        # First-seen -> False, repeated -> True, different hash -> False
        r1 = await redis_svc.check_and_record_raw_hash(h1, ttl_seconds=60)
        r2 = await redis_svc.check_and_record_raw_hash(h1, ttl_seconds=60)
        r3 = await redis_svc.check_and_record_raw_hash(h2, ttl_seconds=60)
        assert r1.checked is True and r1.is_duplicate is False and r1.degraded is False
        assert r2.checked is True and r2.raw_hash_duplicate is True and r2.is_duplicate is True
        assert r3.checked is True and r3.is_duplicate is False
        assert fake_client.set_calls[0][1:] == (60, True)

        # Optional source_event_id uses distinct keyspace and preserves semantic distinction
        s1 = await redis_svc.check_and_record_dedup(
            raw_hash=compute_raw_hash('{"event":"fresh-raw"}'),
            source_type="sysmon",
            source_event_id="rec-42",
            ttl_seconds=60,
        )
        s2 = await redis_svc.check_and_record_dedup(
            raw_hash=compute_raw_hash('{"event":"another-raw"}'),
            source_type="sysmon",
            source_event_id="rec-42",
            ttl_seconds=60,
        )
        assert s1.is_duplicate is False
        assert s2.raw_hash_duplicate is False
        assert s2.source_event_duplicate is True and s2.is_duplicate is True

        # TTL expiration resets Redis Level-1 cache entry cleanly
        fake_client.advance(61.0)
        r_after_ttl = await redis_svc.check_and_record_raw_hash(h1, ttl_seconds=60)
        assert r_after_ttl.checked is True and r_after_ttl.is_duplicate is False

        # Concurrent check-and-record race: exactly 1 winner (False), N-1 duplicates (True)
        race_hash = compute_raw_hash('{"event":"race"}')
        results = await asyncio.gather(
            *[redis_svc.check_and_record_raw_hash(race_hash, ttl_seconds=120) for _ in range(10)]
        )
        assert sum(1 for r in results if not r.is_duplicate) == 1
        assert sum(1 for r in results if r.is_duplicate) == 9

    asyncio.run(_run())


def test_task_a_redis_outage_timeout_recovery_pg_fallback_and_propagation(caplog) -> None:
    class FailingRedisClient:
        async def set(self, *args, **kwargs):
            raise ConnectionError("redis://user:SuperSecretRedisPass@redis:6379 refused")

    class TimeoutRedisClient:
        async def set(self, *args, **kwargs):
            await asyncio.sleep(1.0)
            return True

    async def _run() -> None:
        pg_session = InMemoryDay7Session()
        redis_svc = RedisService()
        ing_svc = IngestionService(dedup_cache=redis_svc)
        norm_svc = NormalizationService()

        shared_raw = json.dumps(
            {
                "timestamp": _iso_utc(),
                "event_type": "alert",
                "host": "dedup-host-01",
                "alert": {"severity": 3},
            }
        )

        with caplog.at_level(logging.DEBUG, logger="autosoc"):
            # 1. Redis connection outage: fails open -> event NOT dropped, stored in PG cleanly
            redis_svc.client = FailingRedisClient()
            env1 = _make_valid_envelope_dict(raw_payload=shared_raw, sensor_id="s-dedup-1")
            res1 = await ing_svc.ingest_envelope(
                pg_session, env1, normalization_service=norm_svc
            )
            assert res1.possible_duplicate is False
            assert res1.normalization_status in ("normalized", "normalized_with_warnings")
            assert redis_svc.diagnostics["consecutive_failures"] >= 1

            # 2. Redis timeout: degrades gracefully, PostgreSQL fallback STILL detects hash duplicate
            redis_svc.client = TimeoutRedisClient()
            env2 = _make_valid_envelope_dict(raw_payload=shared_raw, sensor_id="s-dedup-2")
            with patch.object(settings, "DEDUP_REDIS_OP_TIMEOUT_SECONDS", 0.05):
                res2 = await ing_svc.ingest_envelope(
                    pg_session, env2, normalization_service=norm_svc
                )
            assert res2.possible_duplicate is True
            n2 = next(n for n in pg_session.normalized_rows if n.ingestion_id == env2["ingestion_id"])
            assert n2.event_metadata["possible_duplicate"] is True

            # 3. Redis recovers (empty fresh Redis cache after outage): PostgreSQL fallback ensures
            # recovery never corrupts or clears duplicate metadata on re-seen hashes
            fresh_redis = FakeAtomicRedisClient()
            redis_svc.client = fresh_redis
            env3 = _make_valid_envelope_dict(raw_payload=shared_raw, sensor_id="s-dedup-3")
            res3 = await ing_svc.ingest_envelope(
                pg_session, env3, normalization_service=norm_svc
            )
            assert res3.possible_duplicate is True
            n3 = next(n for n in pg_session.normalized_rows if n.ingestion_id == env3["ingestion_id"])
            assert n3.event_metadata["possible_duplicate"] is True

            # Verify Redis cache was also populated for subsequent Level-1 hits on fresh hash
            fresh_payload = json.dumps(
                {
                    "timestamp": _iso_utc(),
                    "event_type": "flow",
                    "host": "dedup-host-02",
                }
            )
            env4 = _make_valid_envelope_dict(raw_payload=fresh_payload, sensor_id="s-dedup-4")
            res4 = await ing_svc.ingest_envelope(
                pg_session, env4, normalization_service=norm_svc
            )
            assert res4.possible_duplicate is False

            # Direct repository call with explicit redis_duplicate=True (e.g. concurrent window)
            env5_model = IngestionEnvelope(
                **_make_valid_envelope_dict(
                    raw_payload=json.dumps({"timestamp": _iso_utc(), "event_type": "flow"}),
                    sensor_id="s-dedup-5",
                )
            )
            raw5 = await persist_raw_envelope(
                pg_session, env5_model, redis_duplicate=True
            )
            assert raw5.possible_duplicate is True

        log_text = "\n".join(r.getMessage() for r in caplog.records)
        assert "SuperSecretRedisPass" not in log_text
        assert shared_raw not in log_text

    asyncio.run(_run())


# ===========================================================================
# TIER 1 — Task B: Kafka Runtime Ingestion & DLQ Bridge Tests (Mocked Broker)
# ===========================================================================


def test_task_b_kafka_valid_consumption_manual_commit_and_duplicate_replay() -> None:
    async def _run() -> None:
        producer = RecordingKafkaProducer()
        kafka_svc = KafkaService(producer_factory=lambda _c: producer)
        session_factory, mem_session = _make_memory_session_factory()
        bridge = KafkaIngestionBridge(
            kafka=kafka_svc,
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            session_factory=session_factory,
        )
        consumer = FakeKafkaConsumer()

        env = _make_valid_envelope_dict(source_type="suricata", sensor_id="kafka-sur-01")
        msg = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=json.dumps(env).encode("utf-8"),
            headers=[("X-Request-ID", b"cid-day34-ok-01")],
        )

        out = await bridge.process_message(msg, consumer=consumer)
        assert out.outcome == "persisted"
        assert out.committed is True
        assert out.dlq_topic is None
        assert len(mem_session.raw_rows) == 1
        assert len(mem_session.normalized_rows) == 1
        assert mem_session.normalized_rows[0].event_id is not None
        assert consumer.committed_messages == [msg]
        assert producer.produced == []

        # Duplicate ingestion_id Kafka at-least-once replay commits idempotently without DLQ
        msg_replay = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=json.dumps(env).encode("utf-8"),
        )
        out_replay = await bridge.process_message(msg_replay, consumer=consumer)
        assert out_replay.outcome == "duplicate_idempotent"
        assert out_replay.committed is True
        assert producer.produced == []
        assert len(mem_session.raw_rows) == 1

    asyncio.run(_run())


def test_task_b_kafka_dlq_routing_across_all_four_failure_topics(caplog) -> None:
    async def _run() -> None:
        producer = RecordingKafkaProducer()
        kafka_svc = KafkaService(producer_factory=lambda _c: producer)
        session_factory, mem_session = _make_memory_session_factory()
        bridge = KafkaIngestionBridge(
            kafka=kafka_svc,
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            session_factory=session_factory,
        )
        consumer = FakeKafkaConsumer()

        with caplog.at_level(logging.DEBUG, logger="autosoc"):
            # 1. Invalid/missing envelope fields & malformed JSON -> autosoc.errors.ingestion
            bad_json_msg = FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=b"{broken-json SecretInBody=TopSecret#1",
            )
            r_bad_json = await bridge.process_message(bad_json_msg, consumer=consumer)
            assert r_bad_json.outcome == "dlq_routed" and r_bad_json.committed is True
            assert r_bad_json.dlq_topic == KafkaTopic.ERRORS_INGESTION.value

            missing_field_msg = FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps({"source_type": "suricata", "sensor_id": "s1"}).encode("utf-8"),
            )
            r_missing = await bridge.process_message(missing_field_msg, consumer=consumer)
            assert r_missing.dlq_topic == KafkaTopic.ERRORS_INGESTION.value

            # 2. Parse failure (malformed Sysmon XML payload) -> autosoc.errors.parse
            bad_sysmon_xml = "<Event><BrokenAttr=--password=ParseLeakSecret!</Event>"
            parse_env = _make_valid_envelope_dict(
                source_type="sysmon", raw_payload=bad_sysmon_xml
            )
            parse_msg = FakeKafkaMessage(
                topic=KafkaTopic.RAW_SYSMON.value,
                value=json.dumps(parse_env).encode("utf-8"),
            )
            r_parse = await bridge.process_message(parse_msg, consumer=consumer)
            assert r_parse.outcome == "dlq_routed" and r_parse.committed is True
            assert r_parse.dlq_topic == KafkaTopic.ERRORS_PARSE.value

            # 3. Validation failure (SemanticEventValidator / schema rejection post-parse) -> autosoc.errors.validation
            # Suricata alert missing timestamp parses as JSON in Stage 1/2 but fails normalized timestamp validation
            unnormalized_sur = json.dumps({"event_type": "alert", "alert": {"severity": 2}})
            val_env = _make_valid_envelope_dict(
                source_type="suricata", raw_payload=unnormalized_sur
            )
            val_msg = FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps(val_env).encode("utf-8"),
            )
            r_val = await bridge.process_message(val_msg, consumer=consumer)
            assert r_val.outcome == "dlq_routed" and r_val.committed is True
            assert r_val.dlq_topic == KafkaTopic.ERRORS_VALIDATION.value
            # Accepted normalized events (with non-null event_id) must NEVER include failed records
            assert all(n.event_id is None for n in mem_session.normalized_rows)

            # Windows EventLog malformed XML now triggers parse failure -> autosoc.errors.parse
            win_parse_env = _make_valid_envelope_dict(
                source_type="windows_event_log", raw_payload="<Event/>"
            )
            r_win_parse = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_AUTH.value,
                    value=json.dumps(win_parse_env).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_win_parse.outcome == "dlq_routed" and r_win_parse.committed is True
            assert r_win_parse.dlq_topic == KafkaTopic.ERRORS_PARSE.value

            # 4. Unsupported source (`auditd`, unsupported EventID `4688`, & Zeek `#path x509`) -> autosoc.unsupported
            unsup_src_env = _make_valid_envelope_dict(
                source_type="auditd", raw_payload="type=SYSCALL msg=audit(1732530000.0:1): arch=c000003e"
            )
            r_unsup1 = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.UNSUPPORTED.value,
                    value=json.dumps(unsup_src_env).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_unsup1.dlq_topic == KafkaTopic.UNSUPPORTED.value

            unsup_eid_xml = (
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                "<System><EventID>4688</EventID><TimeCreated SystemTime='2026-12-03T10:00:00Z'/>"
                "<Computer>DC-01.corp.local</Computer></System></Event>"
            )
            r_unsup_eid = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_AUTH.value,
                    value=json.dumps(
                        _make_valid_envelope_dict(source_type="windows_event_log", raw_payload=unsup_eid_xml)
                    ).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_unsup_eid.dlq_topic == KafkaTopic.UNSUPPORTED.value

            zeek_x509 = "#separator \\x09\n#path\tx509\n#fields\tts\tid\tcertificate.subject\n1732530000.0\tFX1\tCN=example"
            unsup_zeek_env = _make_valid_envelope_dict(
                source_type="zeek", raw_payload=zeek_x509
            )
            r_unsup2 = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_ZEEK.value,
                    value=json.dumps(unsup_zeek_env).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_unsup2.dlq_topic == KafkaTopic.UNSUPPORTED.value
            assert all(n.event_id is None for n in mem_session.normalized_rows)

            # 5. Valid Day 34 integrated formats (windows_event_log 4624 + Zeek ssl + Linux sudo) persist cleanly
            win_valid_xml = (
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                "<System><EventID>4624</EventID><EventRecordID>44001</EventRecordID>"
                "<TimeCreated SystemTime='2026-12-04T10:00:00Z'/><Computer>DC-01.corp.local</Computer></System>"
                "<EventData><Data Name='TargetUserName'>alice</Data><Data Name='LogonType'>3</Data></EventData>"
                "</Event>"
            )
            r_win_ok = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_AUTH.value,
                    value=json.dumps(
                        _make_valid_envelope_dict(source_type="windows_event_log", raw_payload=win_valid_xml)
                    ).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_win_ok.outcome == "persisted" and r_win_ok.committed is True
            assert r_win_ok.normalization_status == "normalized"

            zeek_ssl = (
                "#separator \\x09\n#path\tssl\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\tresumed\testablished\n"
                "1796378400.0\tCSslInt1\t10.0.1.15\t52100\t93.184.216.34\t443\tTLSv13\tTLS_AES_256_GCM_SHA384\ttls.example.com\tF\tT"
            )
            r_ssl_ok = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_ZEEK.value,
                    value=json.dumps(
                        _make_valid_envelope_dict(source_type="zeek", raw_payload=zeek_ssl)
                    ).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_ssl_ok.outcome == "persisted" and r_ssl_ok.committed is True
            assert r_ssl_ok.normalization_status == "normalized"

            sudo_line = (
                "2026-12-04T10:00:00Z bastion-01 sudo[4100]: "
                "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx"
            )
            r_sudo_ok = await bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_AUTH.value,
                    value=json.dumps(
                        _make_valid_envelope_dict(source_type="auth", raw_payload=sudo_line)
                    ).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert r_sudo_ok.outcome == "persisted" and r_sudo_ok.committed is True
            assert r_sudo_ok.normalization_status == "normalized"

        # Verify all 4 DLQ topics received structured DeadLetterEventContracts cleanly
        topics_sent = [p["topic"] for p in producer.produced]
        assert KafkaTopic.ERRORS_INGESTION.value in topics_sent
        assert KafkaTopic.ERRORS_PARSE.value in topics_sent
        assert KafkaTopic.ERRORS_VALIDATION.value in topics_sent
        assert KafkaTopic.UNSUPPORTED.value in topics_sent

        # Verify no raw payloads or secrets leaked to logs
        log_blob = "\n".join(r.getMessage() for r in caplog.records)
        assert "SecretInBody" not in log_blob
        assert "ParseLeakSecret!" not in log_blob

    asyncio.run(_run())


def test_task_b_kafka_retries_producer_failure_no_premature_commit_and_shutdown() -> None:
    async def _run() -> None:
        # 1. Transient infra failure recovers within retry budget & commits once
        producer_ok = RecordingKafkaProducer()
        kafka_ok = KafkaService(producer_factory=lambda _c: producer_ok)
        call_count = 0

        class _FlakyIngestion(IngestionService):
            async def persist_raw_receipt(self, session, validation_result, *, source_event_id=None):
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    raise EventPersistenceError("transient DB pool hiccup")
                return await super().persist_raw_receipt(session, validation_result, source_event_id=source_event_id)

        sf, mem_sess = _make_memory_session_factory()
        bridge_retry = KafkaIngestionBridge(
            kafka=kafka_ok,
            ingestion_service=_FlakyIngestion(dedup_cache=RedisService()),
            session_factory=sf,
            max_retries=2,
            retry_base_delay_seconds=0.0,
            retry_max_delay_seconds=0.0,
        )
        consumer_retry = FakeKafkaConsumer()
        env = _make_valid_envelope_dict(source_type="suricata")
        msg_ok = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=json.dumps(env).encode("utf-8"),
        )
        res_ok = await bridge_retry.process_message(msg_ok, consumer=consumer_retry)
        assert call_count == 2
        assert res_ok.outcome == "persisted" and res_ok.committed is True
        assert consumer_retry.committed_messages == [msg_ok]
        assert producer_ok.produced == []

        # 2. Retryable infra failure exhausted -> routes retryable=True to autosoc.errors.ingestion with bounded attempts
        class _AlwaysFailIngestion(IngestionService):
            async def persist_raw_receipt(self, *args, **kwargs):
                raise EventPersistenceError("postgres down")

        producer_dlq = RecordingKafkaProducer()
        bridge_exhaust = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer_dlq),
            ingestion_service=_AlwaysFailIngestion(dedup_cache=RedisService()),
            session_factory=sf,
            max_retries=2,
            retry_base_delay_seconds=0.0,
            retry_max_delay_seconds=0.0,
        )
        consumer_ex = FakeKafkaConsumer()
        env2 = _make_valid_envelope_dict(source_type="suricata")
        msg_ex = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=json.dumps(env2).encode("utf-8"),
        )
        res_ex = await bridge_exhaust.process_message(msg_ex, consumer=consumer_ex)
        assert res_ex.outcome == "dlq_routed" and res_ex.committed is True
        assert res_ex.dlq_topic == KafkaTopic.ERRORS_INGESTION.value
        assert res_ex.attempts == 3
        assert producer_dlq.produced[0]["value"]["retryable"] is True
        assert producer_dlq.produced[0]["value"]["failure_disposition"] == FailureDisposition.RETRYABLE.value
        assert producer_dlq.produced[0]["value"]["correlation"]["attempt"] == 3

        # 3. Producer failure: DLQ fails -> manual offset MUST NOT be committed
        producer_broken = RecordingKafkaProducer(fail_with="BrokerNotAvailableError")
        bridge_no_commit = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer_broken),
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            session_factory=sf,
        )
        consumer_no_commit = FakeKafkaConsumer()
        bad_msg = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=b"not-json",
        )
        res_nc = await bridge_no_commit.process_message(bad_msg, consumer=consumer_no_commit)
        assert res_nc.outcome == "failed_no_commit"
        assert res_nc.committed is False
        assert consumer_no_commit.committed_messages == []

        # 4. Consumer runtime loop starts without duplicates and shuts down cleanly closing consumer
        env_loop = _make_valid_envelope_dict(source_type="suricata")
        fake_loop_consumer = FakeKafkaConsumer(
            messages=[
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_SURICATA.value,
                    value=json.dumps(env_loop).encode("utf-8"),
                )
            ]
        )
        loop_kafka = KafkaService(
            producer_factory=lambda _c: RecordingKafkaProducer(),
            consumer_factory=lambda _c: fake_loop_consumer,
        )
        loop_kafka.admin = object()  # mark broker healthy for worker startup
        sf_loop, mem_loop = _make_memory_session_factory()
        bridge_life = KafkaIngestionBridge(
            kafka=loop_kafka,
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            session_factory=sf_loop,
        )
        await bridge_life.start()
        first_task = bridge_life._task
        await bridge_life.start()  # idempotent: no duplicate consumer task
        assert bridge_life._task is first_task
        assert bridge_life.is_running is True
        await asyncio.sleep(0.25)
        await bridge_life.stop()
        assert bridge_life.is_running is False
        assert fake_loop_consumer.closed is True
        assert fake_loop_consumer.subscribed_topics == list(RAW_INGESTION_TOPICS)
        assert len(mem_loop.normalized_rows) == 1
        assert len(fake_loop_consumer.committed_messages) == 1

    asyncio.run(_run())


def test_task_b_http_ingest_unaffected_when_kafka_down() -> None:
    """Ensure Kafka outage never prevents FastAPI startup or synchronous /ingest."""
    mem_session = InMemoryDay7Session()

    async def _override_db():
        yield mem_session

    app.dependency_overrides[get_db] = _override_db
    try:
        with patch("app.core.lifespan.kafka_service.connect", return_value=None), patch(
            "app.core.lifespan.kafka_service.check_health", return_value=False
        ), patch("app.core.lifespan.redis_service.connect", return_value=None), patch(
            "app.core.lifespan.redis_service.check_health", return_value=False
        ), patch("app.core.lifespan.qdrant_service.connect", return_value=None), patch(
            "app.core.lifespan.qdrant_service.check_health", return_value=False
        ):
            with TestClient(app, raise_server_exceptions=False) as client:
                r = client.post(
                    "/api/v1/events/ingest",
                    json=_make_valid_envelope_dict(source_type="suricata", sensor_id="http-no-kafka"),
                )
                assert r.status_code == 201
                assert r.json()["normalization_status"] == "normalized"
    finally:
        app.dependency_overrides.clear()


# ===========================================================================
# TIER 2 — Real Live Container Infrastructure Tests (Redis + Kafka + PostgreSQL)
# ===========================================================================


def test_live_redis_level1_dedup_ttl_and_concurrency() -> None:
    """Real Redis (127.0.0.1:6379) atomic SET NX EX, TTL expiry, and concurrent dedup."""
    async def _run() -> None:
        svc = RedisService()
        raw_hash = compute_raw_hash(f"live-redis-day34-{uuid4()}")
        raw_key = build_raw_hash_dedup_key(raw_hash)
        src_id = f"live-src-{uuid4()}"
        src_key = build_source_event_dedup_key("sysmon", src_id)

        with patch.object(settings, "REDIS_HOST", "127.0.0.1"):
            await svc.connect()
            if svc.client is None:
                pytest.skip("Live Redis unavailable at 127.0.0.1:6379")
                return
            try:
                await svc.client.delete(raw_key, src_key)

                # Atomic SET NX EX concurrency race against real Redis server
                outcomes = await asyncio.gather(
                    *[svc.check_and_record_raw_hash(raw_hash, ttl_seconds=2) for _ in range(8)]
                )
                assert all(o.checked and not o.degraded for o in outcomes)
                assert sum(1 for o in outcomes if not o.is_duplicate) == 1
                assert sum(1 for o in outcomes if o.is_duplicate) == 7

                # Verify real TTL key expires in Redis
                await asyncio.sleep(2.3)
                after_ttl = await svc.check_and_record_raw_hash(raw_hash, ttl_seconds=5)
                assert after_ttl.checked is True and after_ttl.is_duplicate is False

                # Distinct source_event_id namespace works independently
                s1 = await svc.check_and_record_source_event_id("sysmon", src_id, ttl_seconds=5)
                s2 = await svc.check_and_record_source_event_id("sysmon", src_id, ttl_seconds=5)
                assert s1.is_duplicate is False and s2.is_duplicate is True
            finally:
                if svc.client is not None:
                    await svc.client.delete(raw_key, src_key)
                await svc.close()

    asyncio.run(_run())


def test_live_kafka_postgres_redis_end_to_end_and_dlq_publish() -> None:
    """Real Kafka (127.0.0.1:9092) + Real PostgreSQL + Real Redis produce/consume/DLQ round-trip."""
    async def _cleanup_live_pg() -> None:
        pg_uri = settings.async_database_uri.replace("@localhost:", "@127.0.0.1:")
        eng = create_async_engine(pg_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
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

    async def _run() -> None:
        pg_uri = settings.async_database_uri.replace("@localhost:", "@127.0.0.1:")
        pg_engine = create_async_engine(pg_uri, poolclass=NullPool)
        pg_factory = async_sessionmaker(pg_engine, class_=AsyncSession, expire_on_commit=False)
        live_redis = RedisService()
        live_kafka = KafkaService()
        live_raw_key: Optional[str] = None
        consumer = None

        with patch.object(settings, "KAFKA_BROKERS", "127.0.0.1:9092"), patch.object(
            settings, "REDIS_HOST", "127.0.0.1"
        ):
            try:
                try:
                    async with pg_factory() as s:
                        await s.execute(text("SELECT 1"))
                except Exception as exc:
                    pytest.skip(f"Live PostgreSQL unavailable for Day 34 live test: {exc}")
                    return

                await live_redis.connect()
                await live_kafka.connect()
                if live_kafka.admin is None:
                    pytest.skip("Live Kafka unavailable at 127.0.0.1:9092")
                    return

                await live_kafka.ensure_topics(
                    [t.value for t in KafkaTopic], timeout_seconds=10.0
                )
                await _cleanup_live_pg()

                ing_id = str(uuid4())
                env_dict = _make_valid_envelope_dict(
                    source_type="suricata",
                    sensor_id=f"{_LIVE_SENSOR_PREFIX}live-01",
                    ingestion_id=ing_id,
                )
                live_raw_key = build_raw_hash_dedup_key(env_dict["raw_hash"])
                if live_redis.client is not None:
                    await live_redis.client.delete(live_raw_key)

                # Publish valid RawKafkaMessageContract onto live autosoc.raw.suricata
                env_model = IngestionEnvelope(**env_dict)
                contract = RawKafkaMessageContract(
                    topic=KafkaTopic.RAW_SURICATA,
                    partition_key=build_kafka_message_key(
                        sensor_id=env_model.sensor_id,
                        source_type=env_model.source_type.value,
                        raw_hash=env_model.raw_hash,
                        ingestion_id=env_model.ingestion_id,
                    ),
                    envelope=env_model,
                    correlation=KafkaCorrelationMetadata(
                        correlation_id=f"day34live{uuid4().hex[:12]}",
                        ingestion_id=env_model.ingestion_id,
                        source_type=env_model.source_type.value,
                        sensor_id=env_model.sensor_id,
                        raw_hash=env_model.raw_hash,
                        ingest_time=env_model.ingest_time,
                        pipeline_stage=PipelineFailureStage.INGESTION,
                    ),
                )
                # Consume with dedicated test group at tail offset before publishing so prior backlog cannot starve polling
                group_id = f"day34-live-test-{uuid4().hex[:8]}"
                consumer = await asyncio.to_thread(
                    live_kafka.create_consumer, group_id=group_id, auto_offset_reset="latest"
                )
                await asyncio.to_thread(consumer.subscribe, [KafkaTopic.RAW_SURICATA.value])
                for _ in range(30):
                    await asyncio.to_thread(consumer.poll, 0.25)
                    assigned = await asyncio.to_thread(consumer.assignment)
                    if assigned:
                        await asyncio.to_thread(consumer.poll, 0.1)
                        break

                await live_kafka.publish_raw_envelope(contract)

                bridge = KafkaIngestionBridge(
                    kafka=live_kafka,
                    ingestion_service=IngestionService(dedup_cache=live_redis),
                    session_factory=pg_factory,
                )

                # Poll until our specific ingestion_id message arrives from live broker
                matched_outcome = None
                for _ in range(30):
                    msg = await asyncio.to_thread(consumer.poll, 0.5)
                    if msg is None or (msg.error() is not None):
                        continue
                    out = await bridge.process_message(msg, consumer=consumer)
                    if out.ingestion_id == ing_id:
                        matched_outcome = out
                        break

                assert matched_outcome is not None
                assert matched_outcome.outcome == "persisted"
                assert matched_outcome.committed is True

                async with pg_factory() as verify_sess:
                    persisted_norm = await verify_sess.scalar(
                        select(NormalizedEvent).where(NormalizedEvent.ingestion_id == ing_id)
                    )
                    assert persisted_norm is not None
                    assert persisted_norm.event_id is not None

                # Also test live DLQ publish + readback on autosoc.errors.ingestion
                dlq_group = f"day34-dlq-test-{uuid4().hex[:8]}"
                dlq_consumer = await asyncio.to_thread(
                    live_kafka.create_consumer, group_id=dlq_group, auto_offset_reset="latest"
                )
                await asyncio.to_thread(dlq_consumer.subscribe, [KafkaTopic.ERRORS_INGESTION.value])
                # Allow partition assignment
                for _ in range(8):
                    await asyncio.to_thread(dlq_consumer.poll, 0.25)

                dlq_ing_id = str(uuid4())
                await bridge.process_message(
                    FakeKafkaMessage(
                        topic=KafkaTopic.RAW_SURICATA.value,
                        value=json.dumps({"ingestion_id": dlq_ing_id, "source_type": "suricata"}).encode("utf-8"),
                    ),
                    consumer=None,
                )
                found_dlq = False
                for _ in range(20):
                    dmsg = await asyncio.to_thread(dlq_consumer.poll, 0.5)
                    if dmsg is None or dmsg.error() is not None:
                        continue
                    body = json.loads(dmsg.value().decode("utf-8"))
                    if body.get("correlation", {}).get("ingestion_id") == dlq_ing_id:
                        assert body["target_topic"] == KafkaTopic.ERRORS_INGESTION.value
                        assert body["retryable"] is False
                        found_dlq = True
                        break
                await asyncio.to_thread(dlq_consumer.close)
                assert found_dlq is True
            finally:
                if consumer is not None:
                    try:
                        await asyncio.to_thread(consumer.close)
                    except Exception:
                        pass
                if live_redis.client is not None and live_raw_key is not None:
                    await live_redis.client.delete(live_raw_key)
                await live_kafka.close()
                await live_redis.close()
                await _cleanup_live_pg()
                await pg_engine.dispose()

    asyncio.run(_run())
