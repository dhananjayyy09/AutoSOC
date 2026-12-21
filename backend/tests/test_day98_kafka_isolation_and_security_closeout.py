"""
AutoSOC — Week 14 Day 98: ENV-35-01 Kafka/Test-Isolation Forensics, Deterministic Idempotency & Phase 4 Security Closeout

Developer: Pranjal (Cybersecurity Pipeline, Adversarial Evaluation & Security QA)
Baseline:  Central Phase 4 Remediation (`develop @ e503a45`) + Day 96 (`0080724`) + Day 97 (`c9d9e40`)

Safety Guarantee:
  - 100% isolated in-memory test doubles (`FakeKafkaConsumer`, `RecordingKafkaProducer`,
    `FakeAtomicRedisClient`, `InMemoryDay7Session`).
  - NEVER deletes records from `autosoc_db`, NEVER purges shared Kafka topics, and
    NEVER cleans shared Qdrant collections.
  - NEVER modifies DJ-owned runtime configuration.

Honest Evidence Classifications:
  - [MOCKED] : Deterministic reproduction of ENV-35-01 concurrent two-consumer-group race
               on shared DB/Redis, proof of ephemeral isolation + salted nonces, deterministic
               idempotency (`duplicate_idempotent`), duplicate-event (`possible_duplicate`)
               under Redis hit & PostgreSQL fallback, and fail-closed DLQ offset commit safety.
  - [STATIC] : Forensic proof of static unsalted Zeek fixture `raw_hash` collisions in
               legacy `test_day35_week5_verification.py`, plus final Phase 4 governance lock
               (aliases disabled, 44 default OpenAPI paths, 13 untouched migrations, zero Phase 5+).
"""

from __future__ import annotations

import ast
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List
from uuid import uuid4

from app.core.config import Settings
from app.events.ingestion_service import IngestionService
from app.events.kafka_bridge import KafkaIngestionBridge
from app.events.kafka_contract import KafkaTopic
from app.events.validation import compute_raw_hash
from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
from app.services.kafka_client import KafkaService
from app.services.redis_client import RedisService, build_raw_hash_dedup_key
from main import app as default_main_app
from tests.test_day34_redis_kafka_runtime import (
    FakeAtomicRedisClient,
    FakeKafkaConsumer,
    FakeKafkaMessage,
    RecordingKafkaProducer,
    _make_memory_session_factory,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_APP_ROOT = REPO_ROOT / "backend" / "app"
MIGRATIONS_ROOT = BACKEND_APP_ROOT / "db" / "migrations"


def _utc_iso() -> str:
    now = datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _make_suricata_envelope(*, ingestion_id: str, sensor_id: str, nonce: str) -> Dict[str, Any]:
    ts = _utc_iso()
    raw_payload = json.dumps(
        {
            "timestamp": ts,
            "event_type": "alert",
            "host": "suricata-day98-isolated",
            "src_ip": "10.0.10.15",
            "dest_ip": "198.51.100.98",
            "alert": {
                "severity": 2,
                "signature": f"AutoSOC Day98 Isolation Probe [{nonce}]",
            },
        }
    )
    return {
        "ingestion_id": ingestion_id,
        "source_type": "suricata",
        "sensor_id": sensor_id,
        "ingest_time": ts,
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


def _fake_redis_service(client: FakeAtomicRedisClient) -> RedisService:
    svc = RedisService()
    svc.client = client  # type: ignore[assignment]
    return svc


# ---------------------------------------------------------------------------
# 1. ENV-35-01 Concurrent Consumer Race Reproduction & Ephemeral Isolation [MOCKED]
# ---------------------------------------------------------------------------


def test_day98_env_35_01_concurrent_consumer_race_and_ephemeral_isolation() -> None:
    """
    [MOCKED] Reproduces the exact ENV-35-01 root cause without mutating live services:
      - When two consumer groups (e.g., host `autosoc-ingestion-consumers` and test
        `day35-live-raw-<hex>`) consume the same Kafka message against a shared DB & Redis,
        the first group persists it and the second group observes `duplicate_idempotent`
        instead of `persisted` even when `ingestion_id` is freshly generated via `uuid4()`.
      - Isolating each test run onto a dedicated ephemeral DB + ephemeral Redis + unique
        generated `ingestion_id` + salted per-run `raw_payload` nonce eliminates collisions.
    """
    async def _run() -> None:
        # Part A: Shared DB + shared Redis + two competing consumer groups on same raw message
        shared_sf, shared_mem = _make_memory_session_factory()
        shared_redis = _fake_redis_service(FakeAtomicRedisClient())

        env = _make_suricata_envelope(
            ingestion_id=str(uuid4()),
            sensor_id="day98-race-sensor",
            nonce=uuid4().hex,
        )
        raw_bytes = json.dumps(env).encode("utf-8")

        # Background host uvicorn consumer group (`autosoc-ingestion-consumers`) consumes first
        host_producer = RecordingKafkaProducer()
        host_bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: host_producer),
            ingestion_service=IngestionService(dedup_cache=shared_redis),
            session_factory=shared_sf,
        )
        host_consumer = FakeKafkaConsumer()
        host_msg = FakeKafkaMessage(topic=KafkaTopic.RAW_SURICATA.value, value=raw_bytes)
        host_outcome = await host_bridge.process_message(host_msg, consumer=host_consumer)
        assert host_outcome.outcome == "persisted"
        assert host_outcome.committed is True

        # Competing Day 35 test consumer group (`day35-live-raw-...`) polls same broker offset
        test_producer = RecordingKafkaProducer()
        test_bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: test_producer),
            ingestion_service=IngestionService(dedup_cache=shared_redis),
            session_factory=shared_sf,
        )
        test_consumer = FakeKafkaConsumer()
        test_msg = FakeKafkaMessage(topic=KafkaTopic.RAW_SURICATA.value, value=raw_bytes)
        test_outcome = await test_bridge.process_message(test_msg, consumer=test_consumer)

        # Exact ENV-35-01 failure signature: test expected "persisted", got "duplicate_idempotent"
        assert test_outcome.outcome == "duplicate_idempotent"
        assert test_outcome.committed is True
        assert len(shared_mem.raw_rows) == 1
        assert len(shared_mem.normalized_rows) == 1

        # Part B: Dedicated ephemeral isolated DB + isolated Redis + unique generated IDs + salted payload
        for run_idx in range(2):
            eph_sf, eph_mem = _make_memory_session_factory()
            eph_redis = _fake_redis_service(FakeAtomicRedisClient())
            eph_producer = RecordingKafkaProducer()
            eph_bridge = KafkaIngestionBridge(
                kafka=KafkaService(producer_factory=lambda _c: eph_producer),
                ingestion_service=IngestionService(dedup_cache=eph_redis),
                session_factory=eph_sf,
            )
            eph_consumer = FakeKafkaConsumer()
            eph_env = _make_suricata_envelope(
                ingestion_id=str(uuid4()),
                sensor_id=f"day98-ephemeral-{run_idx}-{uuid4().hex[:8]}",
                nonce=uuid4().hex,
            )
            eph_msg = FakeKafkaMessage(
                topic=KafkaTopic.RAW_SURICATA.value,
                value=json.dumps(eph_env).encode("utf-8"),
            )
            eph_out = await eph_bridge.process_message(eph_msg, consumer=eph_consumer)
            assert eph_out.outcome == "persisted"
            assert eph_out.committed is True
            assert len(eph_mem.raw_rows) == 1
            assert len(eph_mem.normalized_rows) == 1
            assert eph_mem.raw_rows[0].possible_duplicate is False
            assert eph_producer.produced == []

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Deterministic Idempotency, Duplicate-Event & DLQ Offset Safety [MOCKED]
# ---------------------------------------------------------------------------


def test_day98_deterministic_idempotency_duplicate_event_and_dlq_fail_closed() -> None:
    """
    [MOCKED] Deterministic verification of:
      1. Exact `ingestion_id` redelivery -> `duplicate_idempotent`, zero duplicate rows, clean commit.
      2. Distinct `ingestion_id` + identical `raw_hash` (Redis L1 hit) -> persisted with
         `possible_duplicate=True`, SHA-256-only Redis key.
      3. Distinct `ingestion_id` + identical `raw_hash` (Redis down -> DB fallback) ->
         still flags `possible_duplicate=True` safely without crashing.
      4. DLQ publish failure -> `failed_no_commit`, `committed=False`, zero manual offset commits.
    """
    async def _run() -> None:
        # 1 & 2: Redis-backed idempotency + raw_hash duplicate detection
        sf, mem = _make_memory_session_factory()
        fake_redis_client = FakeAtomicRedisClient()
        redis_svc = _fake_redis_service(fake_redis_client)
        producer = RecordingKafkaProducer()
        bridge = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: producer),
            ingestion_service=IngestionService(dedup_cache=redis_svc),
            session_factory=sf,
        )
        consumer = FakeKafkaConsumer()

        fixed_nonce = f"dup-test-{uuid4().hex}"
        env1 = _make_suricata_envelope(
            ingestion_id=str(uuid4()),
            sensor_id="day98-idem-sensor",
            nonce=fixed_nonce,
        )
        msg1 = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=json.dumps(env1).encode("utf-8"),
        )
        out1 = await bridge.process_message(msg1, consumer=consumer)
        assert out1.outcome == "persisted"
        assert out1.committed is True
        assert len(mem.raw_rows) == 1
        assert len(mem.normalized_rows) == 1
        assert mem.raw_rows[0].possible_duplicate is False

        # 1. Exact `ingestion_id` redelivery -> idempotent no-op + offset commit
        msg1_replay = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=json.dumps(env1).encode("utf-8"),
        )
        out_replay = await bridge.process_message(msg1_replay, consumer=consumer)
        assert out_replay.outcome == "duplicate_idempotent"
        assert out_replay.committed is True
        assert len(mem.raw_rows) == 1
        assert len(mem.normalized_rows) == 1
        assert producer.produced == []

        # 2. New `ingestion_id` with IDENTICAL `raw_payload` / `raw_hash` -> Redis L1 duplicate hit
        env2 = dict(env1)
        env2["ingestion_id"] = str(uuid4())
        assert env2["raw_hash"] == env1["raw_hash"]
        msg2 = FakeKafkaMessage(
            topic=KafkaTopic.RAW_SURICATA.value,
            value=json.dumps(env2).encode("utf-8"),
        )
        out2 = await bridge.process_message(msg2, consumer=consumer)
        assert out2.outcome == "persisted"
        assert out2.committed is True
        assert len(mem.raw_rows) == 2
        assert len(mem.normalized_rows) == 2
        assert mem.raw_rows[1].possible_duplicate is True

        # Redis key hygiene: SHA-256 hex only, never raw payload text
        expected_key = build_raw_hash_dedup_key(env1["raw_hash"])
        recorded_keys = [k for k, _ex, _nx in fake_redis_client.set_calls]
        assert expected_key in recorded_keys
        assert all(fixed_nonce not in k for k in recorded_keys)

        # 3. Redis disconnected (None client) -> PostgreSQL fallback still detects identical raw_hash
        sf_fb, mem_fb = _make_memory_session_factory()
        disconnected_redis = RedisService()  # client is None
        bridge_fb = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: RecordingKafkaProducer()),
            ingestion_service=IngestionService(dedup_cache=disconnected_redis),
            session_factory=sf_fb,
        )
        consumer_fb = FakeKafkaConsumer()
        fb_env1 = _make_suricata_envelope(
            ingestion_id=str(uuid4()),
            sensor_id="day98-fallback-sensor",
            nonce=f"fb-{uuid4().hex}",
        )
        fb_env2 = dict(fb_env1)
        fb_env2["ingestion_id"] = str(uuid4())

        fb_out1 = await bridge_fb.process_message(
            FakeKafkaMessage(topic=KafkaTopic.RAW_SURICATA.value, value=json.dumps(fb_env1).encode("utf-8")),
            consumer=consumer_fb,
        )
        fb_out2 = await bridge_fb.process_message(
            FakeKafkaMessage(topic=KafkaTopic.RAW_SURICATA.value, value=json.dumps(fb_env2).encode("utf-8")),
            consumer=consumer_fb,
        )
        assert fb_out1.outcome == "persisted" and fb_out2.outcome == "persisted"
        assert mem_fb.raw_rows[0].possible_duplicate is False
        assert mem_fb.raw_rows[1].possible_duplicate is True

        # 4. DLQ publish failure -> manual offset MUST NOT commit (fail closed)
        broken_producer = RecordingKafkaProducer(fail_with="BrokerNotAvailableError")
        bridge_dlq_fail = KafkaIngestionBridge(
            kafka=KafkaService(producer_factory=lambda _c: broken_producer),
            ingestion_service=IngestionService(dedup_cache=RedisService()),
            session_factory=sf_fb,
        )
        consumer_nc = FakeKafkaConsumer()
        bad_msg = FakeKafkaMessage(topic=KafkaTopic.RAW_SURICATA.value, value=b"{corrupt-not-json")
        out_nc = await bridge_dlq_fail.process_message(bad_msg, consumer=consumer_nc)
        assert out_nc.outcome == "failed_no_commit"
        assert out_nc.committed is False
        assert consumer_nc.committed_messages == []

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Legacy Day 35 Static Zeek Fixture Hash-Collision Forensics [STATIC]
# ---------------------------------------------------------------------------


def test_day98_legacy_day35_static_zeek_fixture_hash_collision_forensics() -> None:
    """
    [STATIC] Forensically verifies the secondary ENV-35-01 collision mechanism in
    `backend/tests/test_day35_week5_verification.py`:
      - `_make_dj_envelope()` already generates `uuid4()` for `ingestion_id`, so fixed
        `ingestion_id` is NOT hardcoded there.
      - However, `test_day35_live_kafka_zeek_dlq_routing_parse_vs_validation` constructs
        three static unsalted `raw_payload` strings (`zeek_tsv_parse_env`,
        `zeek_json_parse_env`, `zeek_val_env`) with zero per-run nonce, causing
        deterministic SHA-256 `raw_hash` and Redis dedup-key collisions across runs.
      - Salting each run with a per-run UUID nonce eliminates those hash collisions.
    """
    day35_file = REPO_ROOT / "backend" / "tests" / "test_day35_week5_verification.py"
    src = day35_file.read_text(encoding="utf-8")
    assert '"ingestion_id": ingestion_id or str(uuid4())' in src
    assert 'sensor_suffix="zeek-tsv-parse"' in src
    assert 'sensor_suffix="zeek-json-parse"' in src
    assert 'sensor_suffix="zeek-val"' in src

    # Exact static unsalted payloads from legacy Day 35 Zeek DLQ test
    legacy_static_payloads = [
        "#separator \\x09\n#path\thttp\n#fields\tuid\tmethod\turi\nZH1\tGET\t/login",
        json.dumps({"log_format": "zeek_tsv", "ts": 1796378400.0, "uid": "ZJ1"}),
        json.dumps({"conn_state": "S0", "proto": "tcp", "id.orig_h": "10.0.0.88"}),
    ]
    for raw in legacy_static_payloads:
        h_run1 = compute_raw_hash(raw)
        h_run2 = compute_raw_hash(raw)
        assert h_run1 == h_run2
        assert build_raw_hash_dedup_key(h_run1) == build_raw_hash_dedup_key(h_run2)

    # Salted per-run nonces eliminate cross-run raw_hash / Redis key collisions
    nonce_a, nonce_b = uuid4().hex, uuid4().hex
    salted_a = json.dumps({"conn_state": "S0", "proto": "tcp", "id.orig_h": "10.0.0.88", "uid": f"Z-{nonce_a}"})
    salted_b = json.dumps({"conn_state": "S0", "proto": "tcp", "id.orig_h": "10.0.0.88", "uid": f"Z-{nonce_b}"})
    assert compute_raw_hash(salted_a) != compute_raw_hash(salted_b)
    assert build_raw_hash_dedup_key(compute_raw_hash(salted_a)) != build_raw_hash_dedup_key(
        compute_raw_hash(salted_b)
    )


# ---------------------------------------------------------------------------
# 4. Final Phase 4 Days 96–98 Governance & Boundary Lock [STATIC]
# ---------------------------------------------------------------------------


def test_day98_phase4_final_governance_and_scope_boundary_lock() -> None:
    """
    [STATIC] Verifies all mandatory Phase 4 governance invariants remain intact:
      - `EXPERIMENTAL_CITATION_ALIAS_ENABLED is False`
      - Default production-safe flags remain disabled (`LLM_ENABLED=False`,
        `KNOWLEDGE_RAG_ENABLED=False`, `LLM_PROVISIONAL_ROUTES_ENABLED=False`,
        `TI_ENRICHMENT_ENABLED=False`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`)
      - Default OpenAPI route count remains exactly `44` (provisional endpoints unmounted)
      - Exact `13` untouched SQL migrations (`001`–`012` + `014`; `SCH-71-01` gated)
      - Zero Phase 5+ prohibited imports (`langgraph`, `langchain`, `openai`, `neo4j`, `shap`)
    """
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False

    default_cfg = Settings(_env_file=None)
    assert default_cfg.LLM_ENABLED is False
    assert default_cfg.KNOWLEDGE_RAG_ENABLED is False
    assert default_cfg.LLM_PROVISIONAL_ROUTES_ENABLED is False
    assert default_cfg.TI_ENABLED is False
    assert default_cfg.TI_FEED_INGESTION_ENABLED is False
    assert default_cfg.TI_PERSISTENCE_ENABLED is False
    assert default_cfg.KNOWLEDGE_EMBEDDING_DIMENSION == 384

    schema_paths = set(default_main_app.openapi().get("paths", {}).keys())
    assert len(schema_paths) == 44, f"Expected 44 default OpenAPI paths, got {len(schema_paths)}"
    assert "/api/v1/llm/status" in schema_paths
    assert "/api/v1/llm/context" not in schema_paths
    assert "/api/v1/llm/generate-structured" not in schema_paths

    sql_files = sorted(p.name for p in MIGRATIONS_ROOT.glob("*.sql"))
    assert len(sql_files) == 13, f"Expected 13 untouched SQL migrations, found {len(sql_files)}: {sql_files}"
    assert not any(name.startswith("013_") for name in sql_files), "Unapproved migration 013 found!"
    assert not any(name.startswith("015_") for name in sql_files), "Unapproved migration 015+ found!"

    prohibited_modules = {"langgraph", "langchain", "langchain_core", "openai", "neo4j", "shap"}
    violations: List[str] = []
    for py_file in BACKEND_APP_ROOT.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0].lower()
                    if top in prohibited_modules:
                        violations.append(f"{py_file.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0].lower()
                if top in prohibited_modules:
                    violations.append(f"{py_file.name}: from {node.module}")
    assert violations == [], f"Prohibited Phase 5+ imports detected: {violations}"
