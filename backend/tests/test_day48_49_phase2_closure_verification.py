"""
AutoSOC Day 48-49 — Phase 2 Closure Reliability, Security, PostgreSQL EXPLAIN ANALYZE,
Redis Outage/Recovery Cache Repair & Isolated Kafka Verification Suite (DJ)

Verifies all remaining Day 48-49 closure checks without mutating shared `autosoc_db`,
flushing Redis, or interfering with external `autosoc-ingestion-workers` consumers:
  1. PostgreSQL GIN full-text search indexes (`idx_normalized_events_command_line_fts`,
     `idx_normalized_events_domain_fts`, `idx_alerts_search_fts`, `idx_incidents_search_fts`),
     live `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` planner behavior, bounded pagination,
     deterministic ordering, LIKE escaping, and adversarial/oversized/SQLi inputs.
  2. Live Redis outage during concurrent alert ingestion -> PostgreSQL ACID dedup & replay
     protection -> live Redis recovery & post-commit cache warming/repair with TTL <= 300s ->
     cross-bucket creation, without ever flushing shared Redis.
  3. Pre-test Kafka consumer-group inspection (`autosoc-ingestion-workers`) plus live broker
     end-to-end produce / manual-commit / idempotent replay / DLQ routing strictly on an
     isolated ephemeral Kafka topic (`autosoc.test.day48.raw.*`) and isolated ephemeral PG DB.
  4. Auth/RBAC fail-closed checks, audit secret/telemetry redaction & fault isolation, live
     Redis `429 + Retry-After` rate limiting & fail-open behavior, and Phase 2 schema/config
     closure invariants (Migrations 001-012 == ORM, zero users/audit_logs tables, safe defaults,
     and unmounted ADR-gated auth/incident mutation endpoints preserved).
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch
from uuid import uuid4

from confluent_kafka import TopicPartition
from confluent_kafka.admin import AdminClient
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app  # noqa: E402
from app.alerts.dedup_contract import (  # noqa: E402
    build_alert_dedup_redis_key,
    compute_alert_dedup_hash,
)
from app.alerts.models import AlertDetectionLinkRecord, AlertRecord  # noqa: E402
from app.alerts.schemas import AlertQueryParams, AlertStatusEnum  # noqa: E402
from app.alerts.service import AlertService  # noqa: E402
from app.audit.logger import build_audit_event_record  # noqa: E402
from app.auth.rbac import (  # noqa: E402
    AuthenticatedPrincipal,
    AuthRoleEnum,
    get_event_auth_enforced,
    get_token_verifier,
)
from app.core.config import settings  # noqa: E402
from app.core.rate_limit import get_rate_limit_redis_service  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import KafkaIngestionBridge  # noqa: E402
from app.events.kafka_contract import KafkaTopic  # noqa: E402
from app.events.models import NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.query_contract import (  # noqa: E402
    NormalizedEventQueryParams,
    NormalizedEventSortField,
    SortOrderEnum,
    Week7EventQueryParams,
)
from app.events.repository import query_normalized_events  # noqa: E402
from app.events.schemas import EventCategoryEnum, NormalizationStatusEnum, SourceTypeEnum  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.incidents.models import IncidentRecord  # noqa: E402
from app.incidents.schemas import IncidentQueryParams, IncidentStatusEnum  # noqa: E402
from app.incidents.service import IncidentService  # noqa: E402
from app.services.kafka_client import KafkaService  # noqa: E402
from app.services.redis_client import RATE_LIMIT_REDIS_PREFIX, RedisService  # noqa: E402

_MIGRATIONS_DIR = BACKEND_ROOT / "app" / "db" / "migrations"


def _db_uri_for(db_name: str) -> str:
    base, _sep, _orig = settings.async_database_uri.rpartition("/")
    return f"{base}/{db_name}"


async def _ensure_pg_or_skip() -> str:
    admin_uri = _db_uri_for("postgres")
    eng = create_async_engine(admin_uri, poolclass=NullPool)
    try:
        async with eng.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return admin_uri
    except Exception as exc:
        pytest.skip(f"PostgreSQL unavailable for Day 48-49 tests: {type(exc).__name__}")
    finally:
        await eng.dispose()


async def _create_and_migrate_isolated_db(admin_uri: str, prefix: str) -> Tuple[str, str]:
    db_name = f"{prefix}_{uuid4().hex[:10]}"
    admin_eng = create_async_engine(
        admin_uri, isolation_level="AUTOCOMMIT", poolclass=NullPool
    )
    try:
        async with admin_eng.connect() as conn:
            await conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    finally:
        await admin_eng.dispose()

    db_uri = _db_uri_for(db_name)
    eng = create_async_engine(db_uri, poolclass=NullPool)
    try:
        for sql_file in sorted(_MIGRATIONS_DIR.glob("*.sql")):
            sql_text = sql_file.read_text(encoding="utf-8")
            async with eng.begin() as conn:
                raw_conn = await conn.get_raw_connection()
                await raw_conn.driver_connection.execute(sql_text)
    finally:
        await eng.dispose()
    return db_name, db_uri


async def _drop_isolated_db(admin_uri: str, db_name: str) -> None:
    admin_eng = create_async_engine(
        admin_uri, isolation_level="AUTOCOMMIT", poolclass=NullPool
    )
    try:
        async with admin_eng.connect() as conn:
            await conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) "
                    "FROM pg_stat_activity "
                    "WHERE datname = :db_name AND pid <> pg_backend_pid()"
                ),
                {"db_name": db_name},
            )
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}"'))
    finally:
        await admin_eng.dispose()


def _collect_plan_nodes(node: Dict[str, Any], out: List[Dict[str, Any]]) -> None:
    out.append(
        {
            "node_type": node.get("Node Type"),
            "index_name": node.get("Index Name"),
            "relation_name": node.get("Relation Name"),
        }
    )
    for child in node.get("Plans") or []:
        if isinstance(child, dict):
            _collect_plan_nodes(child, out)


def _sysmon_envelope(
    *,
    host: str,
    command_line: str,
    ts_iso: Optional[str] = None,
) -> Tuple[str, str, Dict[str, Any]]:
    eff_ts = ts_iso or (datetime.now(timezone.utc) - timedelta(seconds=60)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    utc_time = eff_ts.replace("T", " ").replace("Z", ".000")
    raw_str = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        f"<TimeCreated SystemTime='{eff_ts[:-1]}.000Z'/>"
        f"<Computer>{host}</Computer></System>"
        "<EventData>"
        f"<Data Name='UtcTime'>{utc_time}</Data>"
        "<Data Name='ProcessId'>4242</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
        f"<Data Name='CommandLine'>{command_line}</Data>"
        "<Data Name='User'>CORP\\analyst_ops</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
        "<Data Name='ParentProcessId'>1120</Data>"
        "</EventData></Event>"
    )
    raw_hash = compute_raw_hash(raw_str)
    return raw_str, raw_hash, {
        "ingestion_id": str(uuid4()),
        "source_type": SourceTypeEnum.SYSMON.value,
        "sensor_id": f"sensor-{uuid4().hex[:8]}",
        "ingest_time": eff_ts,
        "raw_hash": raw_hash,
        "raw_payload": raw_str,
    }


def test_day48_pg_search_explain_analyze_gin_indexes_and_adversarial_queries() -> None:
    """
    Verify live PostgreSQL GIN FTS indexes, parameterized EXPLAIN (ANALYZE, BUFFERS) plans,
    ILIKE wildcard escaping, SQLi resistance, deterministic pagination/sorting, and bounds
    enforcement against an isolated ephemeral PostgreSQL database.
    """
    admin_uri = asyncio.run(_ensure_pg_or_skip())

    class _AllowVerifier:
        PRINCIPAL = AuthenticatedPrincipal(
            user_id=f"u-d48-fts-{uuid4().hex[:6]}",
            username="fts_verifier_48",
            role=AuthRoleEnum.ANALYST,
            tenant_id="default",
        )

        async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
            if token != "valid-fts-tok-48":
                raise ValueError("Invalid token")
            return self.PRINCIPAL

    async def _run() -> Dict[str, Any]:
        db_name, db_uri = await _create_and_migrate_isolated_db(admin_uri, "autosoc_day48_fts")
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

        async def _override_db():
            async with fac() as s:
                yield s

        app = create_app()
        app.dependency_overrides[get_db] = _override_db
        app.dependency_overrides[get_token_verifier] = lambda: _AllowVerifier()

        explain_summary: Dict[str, Any] = {}
        try:
            # 1. Verify all Week 7 GIN & active cluster indexes exist and are indisvalid=true
            async with eng.connect() as conn:
                idx_rows = (
                    await conn.execute(
                        text(
                            "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) "
                            "FROM pg_index i "
                            "JOIN pg_class c ON c.oid = i.indexrelid "
                            "WHERE c.relname IN ("
                            "  'idx_normalized_events_command_line_fts',"
                            "  'idx_normalized_events_domain_fts',"
                            "  'idx_alerts_search_fts',"
                            "  'idx_incidents_search_fts',"
                            "  'idx_incidents_active_cluster'"
                            ")"
                        )
                    )
                ).all()
                idx_map = {row[0]: (bool(row[1]), str(row[2])) for row in idx_rows}
                assert set(idx_map.keys()) == {
                    "idx_normalized_events_command_line_fts",
                    "idx_normalized_events_domain_fts",
                    "idx_alerts_search_fts",
                    "idx_incidents_search_fts",
                    "idx_incidents_active_cluster",
                }
                for name, (valid, definition) in idx_map.items():
                    assert valid is True, f"Index {name} is invalid"
                    if name.endswith("_fts"):
                        assert "using gin" in definition.lower()

            # 2. Seed realistic rows (260 NormalizedEvents, 40 Alerts, 20 Incidents) + ANALYZE
            unique_cmd_token = f"xmrigday48token{uuid4().hex[:6]}"
            unique_domain = f"c2node.{uuid4().hex[:6]}.evil.example"
            base_dt = datetime(2026, 12, 6, 8, 0, 0, tzinfo=timezone.utc)
            tie_dt = datetime(2026, 12, 6, 9, 30, 0, tzinfo=timezone.utc)
            tie_alert_ids: List[str] = []

            async with fac() as s:
                for i in range(260):
                    raw_id = str(uuid4())
                    evt_id = str(uuid4())
                    ts_dt = base_dt + timedelta(seconds=i)
                    ts_iso = ts_dt.isoformat().replace("+00:00", "Z")
                    is_target_cmd = i == 175
                    is_target_dom = i == 211
                    is_literal_pct = i == 222
                    cmd = (
                        f"powershell.exe -NoP -W Hidden -Command {unique_cmd_token}"
                        if is_target_cmd
                        else (
                            "cmd.exe /c echo 100%_safe_percent_and_underscore_probe"
                            if is_literal_pct
                            else f"svchost.exe -k netsvcs -p -n worker_{i}"
                        )
                    )
                    dom = (
                        unique_domain
                        if is_target_dom
                        else (f"updates-{i}.corp.internal" if i % 2 == 0 else None)
                    )
                    raw_text = f"raw-{i}-{evt_id}"
                    raw_rec = RawEventEnvelope(
                        ingestion_id=raw_id,
                        source_type=SourceTypeEnum.SYSMON.value,
                        sensor_id=f"sensor-d48-{i % 5}",
                        ingest_time=ts_iso,
                        raw_hash=compute_raw_hash(raw_text),
                        raw_payload=raw_text,
                        payload_size_bytes=len(raw_text),
                        processing_status="normalized",
                        tenant_id="default",
                    )
                    s.add(raw_rec)
                    await s.flush()
                    s.add(
                        NormalizedEvent(
                            event_id=evt_id,
                            ingestion_id=raw_id,
                            raw_envelope_id=raw_rec.id,
                            source_type=SourceTypeEnum.SYSMON.value,
                            sensor_id=f"sensor-d48-{i % 5}",
                            event_timestamp=ts_iso,
                            event_category=EventCategoryEnum.PROCESS.value,
                            event_type="process.create",
                            host=f"win-fts-{i % 10}.corp.local",
                            command_line=cmd,
                            domain=dom,
                            severity=4 if is_target_cmd else 2,
                            normalization_status=NormalizationStatusEnum.NORMALIZED.value,
                            tenant_id="default",
                            event_metadata={"batch": "day48_fts", "row": i, "tenant_id": "default"},
                        )
                    )

                for j in range(40):
                    a_id = str(uuid4())
                    if j in (10, 11):
                        tie_alert_ids.append(a_id)
                    a_updated = tie_dt if j in (10, 11) else (base_dt + timedelta(seconds=j))
                    s.add(
                        AlertRecord(
                            alert_id=a_id,
                            dedup_hash=compute_alert_dedup_hash(
                                detector_id=f"det-{j}",
                                host=f"win-fts-{j % 5}.corp.local",
                                timestamp=(base_dt + timedelta(seconds=j))
                                .isoformat()
                                .replace("+00:00", "Z"),
                                dedup_window_seconds=300,
                            ),
                            dedup_bucket=int((base_dt + timedelta(seconds=j)).timestamp()) // 300,
                            dedup_window_seconds=300,
                            detection_count=1,
                            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                            detector_id=f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{j:04d}",
                            detector_version="1.0.0",
                            rule_family="process_creation",
                            rule_id=f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{j:04d}",
                            rule_name=(
                                f"Sigma Encoded {unique_cmd_token}"
                                if j == 15
                                else f"Baseline Sigma Rule {j}"
                            ),
                            title=(
                                f"Suspicious {unique_cmd_token} Launch"
                                if j == 15
                                else f"Baseline Alert Title {j}"
                            ),
                            description="Day 48 FTS alert fixture",
                            severity=4 if j == 15 else 2,
                            confidence=0.95,
                            status=AlertStatusEnum.OPEN.value,
                            host=f"win-fts-{j % 5}.corp.local",
                            event_ids=[str(uuid4())],
                            detection_result_ids=[str(uuid4())],
                            evidence=[],
                            matched_indicators=[],
                            mitre_tactics=[],
                            mitre_techniques=[],
                            tenant_id="default",
                            alert_metadata={"tenant_id": "default"},
                            first_seen=base_dt + timedelta(seconds=j),
                            last_seen=base_dt + timedelta(seconds=j),
                            created_at=base_dt + timedelta(seconds=j),
                            updated_at=a_updated,
                        )
                    )

                for k in range(20):
                    s.add(
                        IncidentRecord(
                            incident_id=str(uuid4()),
                            grouping_key=hashlib.sha256(f"inc-{k}".encode()).hexdigest(),
                            grouping_window_seconds=900,
                            title=(
                                f"[process_creation] {unique_cmd_token} on win-fts-0"
                                if k == 7
                                else f"[process_creation] Routine Incident {k}"
                            ),
                            description="Day 48 FTS incident fixture",
                            summary=f"Summary batch item {k}",
                            rule_family="process_creation",
                            primary_host=f"win-fts-{k % 4}.corp.local",
                            affected_hosts=[f"win-fts-{k % 4}.corp.local"],
                            affected_users=[],
                            severity=4 if k == 7 else 2,
                            status=IncidentStatusEnum.NEW.value,
                            alert_count=1,
                            alert_ids=[str(uuid4())],
                            event_ids=[str(uuid4())],
                            mitre_tactics=[],
                            mitre_techniques=[],
                            timeline=[],
                            tenant_id="default",
                            first_seen=base_dt + timedelta(seconds=k),
                            last_seen=base_dt + timedelta(seconds=k),
                        )
                    )

                await s.commit()

            # Gather planner statistics cleanly via ANALYZE in its own committed txn
            async with eng.begin() as conn:
                await conn.execute(text("ANALYZE normalized_events"))
                await conn.execute(text("ANALYZE alerts"))
                await conn.execute(text("ANALYZE incidents"))

            explain_queries = {
                "normalized_events_command_line_fts": (
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                    "SELECT id FROM normalized_events "
                    "WHERE to_tsvector('simple', COALESCE(command_line, '')) "
                    "@@ plainto_tsquery('simple', :q)",
                    unique_cmd_token,
                    "idx_normalized_events_command_line_fts",
                ),
                "normalized_events_domain_fts": (
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                    "SELECT id FROM normalized_events "
                    "WHERE to_tsvector('simple', COALESCE(domain, '')) "
                    "@@ plainto_tsquery('simple', :q)",
                    unique_domain,
                    "idx_normalized_events_domain_fts",
                ),
                "alerts_search_fts": (
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                    "SELECT id FROM alerts "
                    "WHERE to_tsvector('simple', "
                    "COALESCE(rule_name, '') || ' ' || COALESCE(title, '') || ' ' "
                    "|| COALESCE(description, '') || ' ' || COALESCE(notes, '')) "
                    "@@ plainto_tsquery('simple', :q)",
                    unique_cmd_token,
                    "idx_alerts_search_fts",
                ),
                "incidents_search_fts": (
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                    "SELECT id FROM incidents "
                    "WHERE to_tsvector('simple', "
                    "COALESCE(title, '') || ' ' || COALESCE(description, '') || ' ' "
                    "|| COALESCE(summary, '') || ' ' || COALESCE(notes, '')) "
                    "@@ plainto_tsquery('simple', :q)",
                    unique_cmd_token,
                    "idx_incidents_search_fts",
                ),
            }

            for key, (sql_text, param_q, expected_idx) in explain_queries.items():
                async with eng.begin() as conn:
                    default_raw = (
                        await conn.execute(text(sql_text), {"q": param_q})
                    ).scalar_one()
                    default_plan = default_raw[0]["Plan"]
                    default_nodes: List[Dict[str, Any]] = []
                    _collect_plan_nodes(default_plan, default_nodes)

                    await conn.execute(text("SET LOCAL enable_seqscan = off"))
                    forced_raw = (
                        await conn.execute(text(sql_text), {"q": param_q})
                    ).scalar_one()
                    forced_plan = forced_raw[0]["Plan"]
                    forced_nodes: List[Dict[str, Any]] = []
                    _collect_plan_nodes(forced_plan, forced_nodes)

                    used_indexes = [
                        n["index_name"] for n in forced_nodes if n.get("index_name")
                    ]
                    assert expected_idx in used_indexes, (
                        f"Expected PG GIN index {expected_idx} for {key}, got {forced_nodes}"
                    )
                    assert forced_plan.get("Actual Rows") == 1, (
                        f"Expected 1 matched row for {key}, got {forced_plan.get('Actual Rows')}"
                    )
                    explain_summary[key] = {
                        "default_top_node": default_plan.get("Node Type"),
                        "default_indexes": [
                            n["index_name"]
                            for n in default_nodes
                            if n.get("index_name")
                        ],
                        "forced_idx_top_node": forced_plan.get("Node Type"),
                        "forced_indexes": used_indexes,
                        "actual_rows": forced_plan.get("Actual Rows"),
                        "execution_time_ms": forced_raw[0].get("Execution Time"),
                    }

            # Observe real repository OR-combined command_line plan (FTS + ILIKE fallback)
            async with eng.begin() as conn:
                or_sql = (
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                    "SELECT id FROM normalized_events "
                    "WHERE (to_tsvector('simple', COALESCE(command_line, '')) "
                    "@@ plainto_tsquery('simple', :q) "
                    "OR command_line ILIKE :pat ESCAPE '\\')"
                )
                or_raw = (
                    await conn.execute(
                        text(or_sql),
                        {"q": unique_cmd_token, "pat": f"%{unique_cmd_token}%"},
                    )
                ).scalar_one()
                explain_summary["normalized_events_repo_or_query"] = {
                    "default_top_node": or_raw[0]["Plan"].get("Node Type"),
                    "actual_rows": or_raw[0]["Plan"].get("Actual Rows"),
                    "execution_time_ms": or_raw[0].get("Execution Time"),
                }

            # 3. Repository parameterized filter verification + deterministic ordering
            async with fac() as s:
                ev_cmd_items, ev_cmd_total = await query_normalized_events(
                    s, Week7EventQueryParams(command_line=unique_cmd_token)
                )
                assert ev_cmd_total == 1 and len(ev_cmd_items) == 1

                ev_dom_items, ev_dom_total = await query_normalized_events(
                    s, NormalizedEventQueryParams(search=unique_domain)
                )
                assert ev_dom_total == 1 and ev_dom_items[0].domain == unique_domain

                # LIKE escaping check: '100%_' matches literal 1 row, NOT unrelated worker rows
                pct_items, pct_total = await query_normalized_events(
                    s, NormalizedEventQueryParams(search="100%_safe")
                )
                assert pct_total == 1 and "100%_safe" in (pct_items[0].command_line or "")

            # 4. API-level adversarial queries, pagination bounds & ?since= tie-breaking
            #    Use TestClient(app) without entering lifespan so external Kafka workers stay isolated.
            headers = {"Authorization": "Bearer valid-fts-tok-48"}
            client = TestClient(app)
            # SQLi strings treated purely as data -> 200 OK with 0 matches, table intact
            for sqli in (
                "'; DROP TABLE alerts; --",
                "x' OR '1'='1",
                "' UNION SELECT NULL,NULL --",
            ):
                r_ev = client.get("/api/v1/events/normalized", params={"search": sqli}, headers=headers)
                assert r_ev.status_code == 200 and r_ev.json()["total"] == 0
                r_al = client.get("/api/v1/alerts", params={"search": sqli}, headers=headers)
                assert r_al.status_code == 200 and r_al.json()["total"] == 0
                r_inc = client.get("/api/v1/incidents", params={"search": sqli}, headers=headers)
                assert r_inc.status_code == 200 and r_inc.json()["total"] == 0

            # Whitespace search normalizes cleanly; control chars / oversized / bounds -> HTTP 422
            r_ws = client.get("/api/v1/events/normalized", params={"search": "   "}, headers=headers)
            assert r_ws.status_code == 200 and r_ws.json()["total"] == 260
            assert (
                client.get(
                    "/api/v1/alerts",
                    params={"search": "bad\x00cmd"},
                    headers=headers,
                ).status_code
                == 422
            )
            assert (
                client.get(
                    "/api/v1/alerts",
                    params={"search": "A" * 129},
                    headers=headers,
                ).status_code
                == 422
            )
            assert (
                client.get(
                    "/api/v1/events/normalized",
                    params={"limit": 0},
                    headers=headers,
                ).status_code
                == 422
            )
            assert (
                client.get(
                    "/api/v1/events/normalized",
                    params={"limit": 101},
                    headers=headers,
                ).status_code
                == 422
            )
            assert (
                client.get(
                    "/api/v1/alerts",
                    params={"offset": -1},
                    headers=headers,
                ).status_code
                == 422
            )
            assert (
                client.get(
                    "/api/v1/incidents",
                    params={"offset": 10001},
                    headers=headers,
                ).status_code
                == 422
            )
            assert (
                client.get(
                    "/api/v1/alerts",
                    params={"unknown_filter": "x"},
                    headers=headers,
                ).status_code
                == 422
            )

            # Deterministic ?since= tie-breaking: identical updated_at ordered by alert_id ASC
            since_iso = tie_dt.isoformat().replace("+00:00", "Z")
            r_since = client.get(
                "/api/v1/alerts",
                params={"since": since_iso, "limit": 10},
                headers=headers,
            )
            assert r_since.status_code == 200
            returned_ids = [item["alert_id"] for item in r_since.json()["items"]]
            assert returned_ids == sorted(tie_alert_ids)

            return explain_summary
        finally:
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    summary = asyncio.run(_run())
    assert "normalized_events_command_line_fts" in summary
    assert "normalized_events_domain_fts" in summary
    assert "alerts_search_fts" in summary
    assert "incidents_search_fts" in summary
    print(
        "\n[DAY48_PG_EXPLAIN_SUMMARY] "
        + json.dumps(summary, sort_keys=True)
    )


def test_day48_redis_outage_recovery_concurrent_burst_and_ttl_cache_repair() -> None:
    """
    Verify Redis down during alert creation & concurrent burst (PostgreSQL ACID fallback)
    followed by live Redis recovery, cache repair with TTL <= dedup_window_seconds, zero
    duplicate Alert rows, and cross-bucket separation — without ever calling FLUSHDB.
    """
    admin_uri = asyncio.run(_ensure_pg_or_skip())

    class _DownRedis:
        async def get_alert_dedup_mapping(self, *_args: Any, **_kwargs: Any) -> Any:
            raise ConnectionError("Simulated Redis outage during lookup")

        async def set_alert_dedup_mapping(self, *_args: Any, **_kwargs: Any) -> Any:
            raise ConnectionError("Simulated Redis outage during write")

    async def _run() -> None:
        live_redis = RedisService()
        await live_redis.connect()
        if live_redis.client is None:
            pytest.skip("Live Redis unavailable at 127.0.0.1:6379")

        db_name, db_uri = await _create_and_migrate_isolated_db(
            admin_uri, "autosoc_day48_redis"
        )
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
        created_redis_keys: List[str] = []

        detector_id = f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d{uuid4().hex[:4]}"
        host = f"win-redis-d48-{uuid4().hex[:6]}.corp.local"
        bucket1_ts = "2026-12-06T08:01:00Z"
        bucket1_ts_2 = "2026-12-06T08:02:00Z"
        bucket2_ts = "2026-12-06T08:06:00Z"  # cross 300s boundary

        dedup_hash_b1 = compute_alert_dedup_hash(
            detector_id=detector_id,
            host=host,
            timestamp=bucket1_ts,
            dedup_window_seconds=300,
        )
        dedup_hash_b2 = compute_alert_dedup_hash(
            detector_id=detector_id,
            host=host,
            timestamp=bucket2_ts,
            dedup_window_seconds=300,
        )
        key_b1 = build_alert_dedup_redis_key(dedup_hash_b1)
        key_b2 = build_alert_dedup_redis_key(dedup_hash_b2)
        created_redis_keys.extend([key_b1, key_b2])

        try:
            await live_redis.client.delete(key_b1, key_b2)

            # Seed 7 distinct RawEventEnvelope -> NormalizedEvent -> DetectionResultRecord tuples
            # (respecting uq_detection_results_event_detector) for bucket 1 & bucket 2
            det_ids_b1: List[str] = []
            det_id_b1_repair_hit = str(uuid4())
            det_id_b2 = str(uuid4())

            async with fac() as s:
                for idx in range(7):
                    raw_id = str(uuid4())
                    evt_id = str(uuid4())
                    ts_use = (
                        bucket2_ts
                        if idx == 6
                        else (bucket1_ts_2 if idx == 5 else bucket1_ts)
                    )
                    raw_rec = RawEventEnvelope(
                        ingestion_id=raw_id,
                        source_type=SourceTypeEnum.SYSMON.value,
                        sensor_id=f"sensor-d48-redis-{idx}",
                        ingest_time=ts_use,
                        raw_hash=compute_raw_hash(raw_id),
                        raw_payload="{}",
                        payload_size_bytes=2,
                        processing_status="normalized",
                    )
                    s.add(raw_rec)
                    await s.flush()
                    norm_row = NormalizedEvent(
                        event_id=evt_id,
                        ingestion_id=raw_id,
                        raw_envelope_id=raw_rec.id,
                        source_type=SourceTypeEnum.SYSMON.value,
                        sensor_id=f"sensor-d48-redis-{idx}",
                        event_timestamp=ts_use,
                        event_category=EventCategoryEnum.PROCESS.value,
                        event_type="process.create",
                        host=host,
                        severity=4,
                        normalization_status=NormalizationStatusEnum.NORMALIZED.value,
                        event_metadata={},
                    )
                    s.add(norm_row)
                    await s.flush()

                    d_id = (
                        det_id_b1_repair_hit
                        if idx == 5
                        else (det_id_b2 if idx == 6 else str(uuid4()))
                    )
                    if idx < 5:
                        det_ids_b1.append(d_id)
                    s.add(
                        DetectionResultRecord(
                            detection_id=d_id,
                            normalized_event_row_id=norm_row.id,
                            source_event_id=evt_id,
                            ingestion_id=raw_id,
                            source_event_ref={
                                "event_id": evt_id,
                                "source_type": "sysmon",
                                "event_type": "process.create",
                                "host": host,
                                "timestamp": ts_use,
                            },
                            event_timestamp=ts_use,
                            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                            detector_id=detector_id,
                            detector_version="1.0.0",
                            severity=4,
                            confidence=0.9,
                            matched_indicators=["powershell.exe"],
                            evidence=[{"field": "process", "value": "powershell.exe"}],
                            mitre_tactics=["Execution"],
                            mitre_techniques=["T1059.001"],
                            explanation="Redis outage recovery test detection",
                            explanation_data={},
                            rule_metadata={
                                "rule_id": detector_id,
                                "title": "Day 48 Redis Test Rule",
                                "logsource": {"product": "windows", "category": "process_creation"},
                            },
                        )
                    )
                await s.commit()

            alert_svc = AlertService(dedup_window_seconds=300, min_severity_to_alert=2)
            down_redis = _DownRedis()

            # A. Concurrent duplicate burst while Redis is down -> 1 created + 4 deduplicated
            async def _process_one(det_id: str, cache_obj: Any) -> str:
                async with fac() as sess:
                    det = await sess.scalar(
                        select(DetectionResultRecord).where(
                            DetectionResultRecord.detection_id == det_id
                        )
                    )
                    norm = await sess.scalar(
                        select(NormalizedEvent).where(
                            NormalizedEvent.id == det.normalized_event_row_id
                        )
                    )
                    out = await alert_svc.process_detection_result(
                        sess, det, norm, redis_cache=cache_obj
                    )
                    return out.disposition

            dispositions = await asyncio.gather(
                *[_process_one(did, down_redis) for did in det_ids_b1]
            )
            assert dispositions.count("created") == 1
            assert dispositions.count("deduplicated") == 4

            # Replay burst while Redis still down -> all 5 replayed, detection_count remains 5
            replay_disps = await asyncio.gather(
                *[_process_one(did, down_redis) for did in det_ids_b1]
            )
            assert replay_disps == ["replayed"] * 5

            async with fac() as s:
                alerts_b1 = (
                    await s.execute(select(AlertRecord).where(AlertRecord.dedup_hash == dedup_hash_b1))
                ).scalars().all()
                assert len(alerts_b1) == 1
                alert_id_b1 = alerts_b1[0].alert_id
                assert alerts_b1[0].detection_count == 5
                assert await s.scalar(select(func.count(AlertDetectionLinkRecord.id))) == 5

            # Live Redis still has cache miss (nothing written during outage)
            assert (await live_redis.get_alert_dedup_mapping(dedup_hash_b1)).hit is False

            # B. Redis recovers -> replay repairs cache key + TTL <= 300s without incrementing count
            assert await _process_one(det_ids_b1[0], live_redis) == "replayed"
            cached = await live_redis.get_alert_dedup_mapping(dedup_hash_b1)
            assert cached.checked is True and cached.hit is True
            assert cached.alert_id == alert_id_b1
            ttl_val = await live_redis.client.ttl(key_b1)
            assert 1 <= ttl_val <= 300

            # C. Evict key again, send new distinct detection in bucket 1 -> deduplicated & re-warmed
            await live_redis.client.delete(key_b1)
            assert await _process_one(det_id_b1_repair_hit, live_redis) == "deduplicated"
            repaired = await live_redis.get_alert_dedup_mapping(dedup_hash_b1)
            assert repaired.hit is True and repaired.alert_id == alert_id_b1

            # D. Cross-bucket hit creates a distinct second Alert cleanly
            assert await _process_one(det_id_b2, live_redis) == "created"
            async with fac() as s:
                total_alerts = await s.scalar(select(func.count(AlertRecord.id)))
                b1_refreshed = await s.scalar(
                    select(AlertRecord).where(AlertRecord.dedup_hash == dedup_hash_b1)
                )
                b2_row = await s.scalar(
                    select(AlertRecord).where(AlertRecord.dedup_hash == dedup_hash_b2)
                )
                assert total_alerts == 2
                assert b1_refreshed is not None and b1_refreshed.detection_count == 6
                assert b2_row is not None and b2_row.detection_count == 1
        finally:
            if live_redis.client is not None:
                try:
                    await live_redis.client.delete(*created_redis_keys)
                except Exception:
                    pass
            await live_redis.close()
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_run())


def test_day48_kafka_isolation_preflight_and_isolated_topic_live_verification() -> None:
    """
    Perform non-destructive Kafka preflight inspection (`autosoc-ingestion-workers`
    consumer-group check) and verify live Kafka broker consumption, manual offset commits
    after PG durability, idempotent replay, and DLQ routing on an isolated ephemeral topic
    (`autosoc.test.day48.raw.*`) + isolated ephemeral PG database.
    """
    admin_uri = asyncio.run(_ensure_pg_or_skip())

    async def _run() -> None:
        live_kafka = KafkaService()
        await live_kafka.connect()
        if live_kafka.admin is None:
            pytest.skip("Live Kafka unavailable at 127.0.0.1:9092")

        # 1. Non-destructive pre-test consumer-group inspection (read-only)
        admin = AdminClient({"bootstrap.servers": settings.KAFKA_BROKERS})
        grp_futures = admin.describe_consumer_groups([settings.KAFKA_CONSUMER_GROUP_ID])
        grp_desc = await asyncio.to_thread(
            grp_futures[settings.KAFKA_CONSUMER_GROUP_ID].result, 5.0
        )
        assert grp_desc.group_id == settings.KAFKA_CONSUMER_GROUP_ID
        active_topics = sorted(
            {
                tp.topic
                for member in (grp_desc.members or [])
                if member.assignment is not None
                for tp in (member.assignment.topic_partitions or [])
            }
        )
        isolated_topic = f"autosoc.test.day48.raw.{uuid4().hex[:8]}"
        # Production workers NEVER subscribe to autosoc.test.day48.*
        assert isolated_topic not in active_topics

        db_name, db_uri = await _create_and_migrate_isolated_db(
            admin_uri, "autosoc_day48_kafka"
        )
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

        consumer = None
        dlq_consumer = None
        try:
            ok_topics = await live_kafka.ensure_topics(
                [isolated_topic, KafkaTopic.ERRORS_INGESTION.value]
            )
            assert ok_topics is True

            group_id = f"day48-isolated-{uuid4().hex[:8]}"
            consumer = await asyncio.to_thread(
                live_kafka.create_consumer,
                group_id=group_id,
                auto_offset_reset="earliest",
            )
            consumer.assign([TopicPartition(isolated_topic, 0, 0)])

            dlq_consumer = await asyncio.to_thread(
                live_kafka.create_consumer,
                group_id=f"day48-dlq-{uuid4().hex[:8]}",
                auto_offset_reset="latest",
            )
            dlq_consumer.subscribe([KafkaTopic.ERRORS_INGESTION.value])
            for _ in range(10):
                await asyncio.to_thread(dlq_consumer.poll, 0.25)
                if dlq_consumer.assignment():
                    break

            bridge = KafkaIngestionBridge(
                kafka=live_kafka,
                ingestion_service=IngestionService(dedup_cache=None),
                session_factory=fac,
            )

            # A. Valid Sysmon envelope -> persisted + manual offset committed
            _, _, env = _sysmon_envelope(
                host="win-kafka-iso-48.corp.local",
                command_line="powershell.exe -NoP -Command Get-Date",
            )
            cid = f"d48-kafka-{uuid4().hex[:8]}"
            await live_kafka.produce_message(
                topic=isolated_topic,
                key=env["ingestion_id"],
                value=env,
                headers={"X-Request-ID": cid},
            )
            msg1 = None
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline:
                m = await asyncio.to_thread(consumer.poll, 0.4)
                if m is not None and m.error() is None:
                    msg1 = m
                    break
            assert msg1 is not None, "Did not receive isolated Kafka message in time"
            out1 = await bridge.process_message(msg1, consumer=consumer)
            assert out1.outcome == "persisted" and out1.committed is True
            committed_tp = (
                await asyncio.to_thread(
                    consumer.committed, [TopicPartition(isolated_topic, 0)], 5.0
                )
            )[0]
            assert committed_tp.offset == msg1.offset() + 1

            # B. Replay identical ingestion_id -> duplicate_idempotent, still 1 DB row
            await live_kafka.produce_message(
                topic=isolated_topic,
                key=env["ingestion_id"],
                value=env,
                headers={"X-Request-ID": f"{cid}-replay"},
            )
            msg2 = None
            deadline2 = time.monotonic() + 10.0
            while time.monotonic() < deadline2:
                m = await asyncio.to_thread(consumer.poll, 0.4)
                if m is not None and m.error() is None:
                    msg2 = m
                    break
            assert msg2 is not None
            out2 = await bridge.process_message(msg2, consumer=consumer)
            assert out2.outcome == "duplicate_idempotent" and out2.committed is True

            async with fac() as s:
                assert await s.scalar(select(func.count(RawEventEnvelope.id))) == 1
                assert await s.scalar(select(func.count(NormalizedEvent.id))) == 1

            # C. Malformed JSON -> routed to autosoc.errors.ingestion & offset committed
            bad_cid = f"d48-dlq-{uuid4().hex[:8]}"
            await live_kafka.produce_message(
                topic=isolated_topic,
                key=bad_cid,
                value=b"{not-valid-json",
                headers={"X-Request-ID": bad_cid},
            )
            msg3 = None
            deadline3 = time.monotonic() + 10.0
            while time.monotonic() < deadline3:
                m = await asyncio.to_thread(consumer.poll, 0.4)
                if m is not None and m.error() is None:
                    msg3 = m
                    break
            assert msg3 is not None
            out3 = await bridge.process_message(msg3, consumer=consumer)
            assert out3.outcome == "dlq_routed" and out3.committed is True
            assert out3.dlq_topic == KafkaTopic.ERRORS_INGESTION.value

            dlq_hit = None
            dlq_deadline = time.monotonic() + 10.0
            while time.monotonic() < dlq_deadline:
                dm = await asyncio.to_thread(dlq_consumer.poll, 0.4)
                if dm is None or dm.error() is not None:
                    continue
                body = json.loads(dm.value().decode("utf-8"))
                if body.get("correlation", {}).get("correlation_id") == bad_cid:
                    dlq_hit = body
                    break
            assert dlq_hit is not None
            assert dlq_hit["failure_stage"] == "ingestion"
        finally:
            if consumer is not None:
                await asyncio.to_thread(consumer.close)
            if dlq_consumer is not None:
                await asyncio.to_thread(dlq_consumer.close)
            try:
                futs = admin.delete_topics([isolated_topic], operation_timeout=5.0)
                await asyncio.to_thread(futs[isolated_topic].result, 5.0)
            except Exception:
                pass
            await live_kafka.close()
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_run())


def test_day48_audit_rbac_ratelimit_and_phase2_closure_invariants(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Verify RBAC fail-closed boundaries, spoofed-header immunity, audit secret/telemetry
    redaction & fault isolation, real Redis 429 + Retry-After + fail-open behavior,
    migration 001-012 <-> ORM 12-table parity, safe defaults, and unmounted ADR endpoints.
    """
    # 1. Config & Phase 2 schema/route invariants
    assert settings.SIGMA_DETECTION_ENABLED is False
    assert settings.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert settings.AUTH_ENFORCE_EVENT_ROUTES is False
    assert settings.ALERT_MIN_SEVERITY == 2
    assert settings.ALERT_DEDUP_WINDOW_SECONDS == 300
    assert settings.INCIDENT_GROUPING_WINDOW_SECONDS == 900
    assert settings.INCIDENT_GROUPING_ANCHOR_POLICY == "fixed_first_seen"

    migration_names = [p.name for p in sorted(_MIGRATIONS_DIR.glob("*.sql"))]
    phase2_names = [name for name in migration_names if name < "013_"]
    assert len(phase2_names) == 12
    assert migration_names[-1] == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert not any(name.startswith("013_") for name in migration_names)
    assert set(Base.metadata.tables.keys()) == {
        "raw_event_envelopes",
        "normalized_events",
        "event_enrichments",
        "detections",
        "detection_lifecycle_history",
        "detection_results",
        "alerts",
        "alert_detection_links",
        "alert_lifecycle_history",
        "incidents",
        "incident_alerts",
        "incident_lifecycle_history",
    }
    assert "users" not in Base.metadata.tables
    assert "audit_logs" not in Base.metadata.tables

    unconfigured_app = create_app()
    schema_paths = unconfigured_app.openapi().get("paths", {})
    assert "/api/v1/auth/login" in schema_paths
    assert "/api/v1/auth/refresh" in schema_paths
    assert "/api/v1/auth/logout" in schema_paths
    assert "/api/v1/auth/me" in schema_paths
    incident_status_methods = schema_paths.get(
        "/api/v1/incidents/{incident_id}/status", {}
    )
    assert "patch" not in {m.lower() for m in incident_status_methods.keys()}

    # 2. Audit redaction completeness & telemetry omission
    redacted = build_audit_event_record(
        event_type="auth.verify_failed",
        actor="analyst_x -p MySecretPass99",
        resource_type="endpoint",
        resource_id="/api/v1/alerts",
        action="PATCH",
        outcome="denied",
        details={
            "password": "leaked_password",
            "jwt_secret": "hs256_secret",
            "api_key": "ak_test_123",
            "access_token": "tok_xyz",
            "raw_payload": "<script>raw</script>",
            "command_line": "powershell -enc AAA",
            "evidence": [{"field": "a"}],
            "stack_trace": "Traceback ...",
            "reason": "Bearer eyJ.fake.jwt",
        },
    )
    assert redacted["details"]["password"] == "[REDACTED]"
    assert redacted["details"]["jwt_secret"] == "[REDACTED]"
    assert redacted["details"]["api_key"] == "[REDACTED]"
    assert redacted["details"]["access_token"] == "[REDACTED]"
    assert redacted["details"]["raw_payload"] == "[OMITTED_SENSITIVE_FIELD]"
    assert redacted["details"]["command_line"] == "[OMITTED_SENSITIVE_FIELD]"
    assert redacted["details"]["evidence"] == "[OMITTED_SENSITIVE_FIELD]"
    assert redacted["details"]["stack_trace"] == "[OMITTED_SENSITIVE_FIELD]"
    assert "MySecretPass99" not in json.dumps(redacted)
    assert "eyJ.fake.jwt" not in json.dumps(redacted)

    admin_uri = asyncio.run(_ensure_pg_or_skip())

    async def _setup_and_run() -> None:
        live_redis = RedisService()
        await live_redis.connect()
        if live_redis.client is None:
            pytest.skip("Live Redis unavailable at 127.0.0.1:6379")

        db_name, db_uri = await _create_and_migrate_isolated_db(
            admin_uri, "autosoc_day48_sec"
        )
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

        async def _override_db():
            async with fac() as s:
                yield s

        user_id_an = f"u-d48-an-{uuid4().hex[:8]}"
        user_id_ro = f"u-d48-ro-{uuid4().hex[:8]}"
        rl_keys_to_clean: List[str] = []

        class _TestVerifier:
            async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
                if token == "tok-an-48":
                    return AuthenticatedPrincipal(
                        user_id=user_id_an,
                        username="an_d48",
                        role=AuthRoleEnum.ANALYST,
                        tenant_id="default",
                    )
                if token == "tok-ro-48":
                    return AuthenticatedPrincipal(
                        user_id=user_id_ro,
                        username="ro_d48",
                        role=AuthRoleEnum.READ_ONLY,
                        tenant_id="default",
                    )
                if token == "tok-inactive-48":
                    return AuthenticatedPrincipal(
                        user_id="u-inactive",
                        username="inactive_d48",
                        role=AuthRoleEnum.ANALYST,
                        is_active=False,
                    )
                if token == "tok-bad-user-48":
                    return AuthenticatedPrincipal(
                        user_id="bad id with spaces",
                        username="bad_d48",
                        role=AuthRoleEnum.ANALYST,
                    )
                raise ValueError("Invalid token")

        class _RedisWrapper:
            async def check_rate_limit(
                self, scope_key: str, *, limit: int, window_seconds: int = 60
            ):
                digest = hashlib.sha256(str(scope_key).encode("utf-8")).hexdigest()[:32]
                bucket = int(time.time() // max(1, int(window_seconds)))
                rl_keys_to_clean.append(f"{RATE_LIMIT_REDIS_PREFIX}:{digest}:{bucket}")
                loop_redis = RedisService()
                await loop_redis.connect()
                try:
                    return await loop_redis.check_rate_limit(
                        scope_key, limit=limit, window_seconds=window_seconds
                    )
                finally:
                    await loop_redis.close()

        class _BrokenRedisClient:
            async def incr(self, *_args: Any, **_kwargs: Any) -> int:
                raise ConnectionError("Simulated Redis outage during incr")

        outage_redis = RedisService()
        outage_redis.client = _BrokenRedisClient()

        try:
            # Verify SQL migration tables in live PG strictly exclude users & audit_logs
            async with eng.connect() as conn:
                tbl_rows = (
                    await conn.execute(
                        text(
                            "SELECT tablename FROM pg_tables "
                            "WHERE schemaname = 'public'"
                        )
                    )
                ).scalars().all()
                assert set(tbl_rows) == set(Base.metadata.tables.keys())

            # Default app (get_token_verifier() -> None): fail closed 401 even with forged headers
            app_default = create_app()
            app_default.dependency_overrides[get_db] = _override_db
            c_default = TestClient(app_default)
            assert (
                c_default.get(
                    "/api/v1/alerts",
                    headers={
                        "X-Role": "admin",
                        "X-User": "spoof",
                        "X-Authenticated-User": "admin",
                        "Authorization": "Bearer forged.jwt.tok",
                    },
                ).status_code
                == 401
            )
            # Events route stays open in default compatibility mode (AUTH_ENFORCE_EVENT_ROUTES=False)
            assert c_default.get("/api/v1/events/normalized").status_code == 200

            # Seed one Alert for RBAC + audit fault isolation PATCH check
            async with fac() as s:
                raw_id = str(uuid4())
                evt_id = str(uuid4())
                ts_iso = "2026-12-06T08:15:00Z"
                raw_rec = RawEventEnvelope(
                    ingestion_id=raw_id,
                    source_type=SourceTypeEnum.SYSMON.value,
                    sensor_id="sensor-d48-sec",
                    ingest_time=ts_iso,
                    raw_hash=compute_raw_hash(raw_id),
                    raw_payload="{}",
                    payload_size_bytes=2,
                    processing_status="normalized",
                    tenant_id="default",
                )
                s.add(raw_rec)
                await s.flush()
                norm_row = NormalizedEvent(
                    event_id=evt_id,
                    ingestion_id=raw_id,
                    raw_envelope_id=raw_rec.id,
                    source_type=SourceTypeEnum.SYSMON.value,
                    sensor_id="sensor-d48-sec",
                    event_timestamp=ts_iso,
                    event_category=EventCategoryEnum.PROCESS.value,
                    event_type="process.create",
                    host="win-sec-48.corp.local",
                    severity=4,
                    normalization_status=NormalizationStatusEnum.NORMALIZED.value,
                    tenant_id="default",
                    event_metadata={"tenant_id": "default"},
                )
                s.add(norm_row)
                await s.flush()
                det_row = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=norm_row.id,
                    source_event_id=evt_id,
                    ingestion_id=raw_id,
                    tenant_id="default",
                    source_event_ref={
                        "event_id": evt_id,
                        "source_type": "sysmon",
                        "event_type": "process.create",
                        "host": "win-sec-48.corp.local",
                        "timestamp": ts_iso,
                        "tenant_id": "default",
                    },
                    event_timestamp=ts_iso,
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d8888",
                    detector_version="1.0.0",
                    severity=4,
                    confidence=0.9,
                    matched_indicators=[],
                    evidence=[],
                    mitre_tactics=[],
                    mitre_techniques=[],
                    explanation="Sec test",
                    explanation_data={},
                    rule_metadata={
                        "rule_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d8888",
                        "title": "Sec Rule",
                        "logsource": {"product": "windows", "category": "process_creation"},
                    },
                )
                s.add(det_row)
                await s.commit()
                await s.refresh(det_row)
                alert_out = await AlertService().process_detection_result(
                    s, det_row, norm_row
                )
                alert_id = alert_out.alert.alert_id

            # App with verifier + live Redis rate limiter
            app_sec = create_app()
            app_sec.dependency_overrides[get_db] = _override_db
            app_sec.dependency_overrides[get_token_verifier] = lambda: _TestVerifier()
            app_sec.dependency_overrides[get_rate_limit_redis_service] = (
                lambda: _RedisWrapper()
            )
            c_sec = TestClient(app_sec)

            # Inactive & malformed principal claims -> 401
            assert (
                c_sec.get(
                    "/api/v1/alerts", headers={"Authorization": "Bearer tok-inactive-48"}
                ).status_code
                == 401
            )
            assert (
                c_sec.get(
                    "/api/v1/alerts", headers={"Authorization": "Bearer tok-bad-user-48"}
                ).status_code
                == 401
            )

            # Staged event auth enforced mode -> 401 without token
            app_sec.dependency_overrides[get_event_auth_enforced] = lambda: True
            assert c_sec.get("/api/v1/events/normalized").status_code == 401
            assert (
                c_sec.post(
                    "/api/v1/events/ingest",
                    json={"invalid": True},
                    headers={"Authorization": "Bearer tok-ro-48"},
                ).status_code
                == 403
            )
            app_sec.dependency_overrides.pop(get_event_auth_enforced, None)

            # read_only denied 403 even when audit emitter raises RuntimeError
            with patch("app.auth.rbac.emit_audit_event", side_effect=RuntimeError("audit down")):
                assert (
                    c_sec.patch(
                        f"/api/v1/alerts/{alert_id}/status",
                        json={"status": "acknowledged"},
                        headers={"Authorization": "Bearer tok-ro-48"},
                    ).status_code
                    == 403
                )

            # Analyst status update commits cleanly even when audit emitter raises
            with patch("app.alerts.service.emit_audit_event", side_effect=RuntimeError("audit down")):
                r_patch = c_sec.patch(
                    f"/api/v1/alerts/{alert_id}/status",
                    json={"status": "acknowledged", "reason": "Verified Day 48"},
                    headers={"Authorization": "Bearer tok-an-48"},
                )
                assert r_patch.status_code == 200
                assert r_patch.json()["alert"]["status"] == "acknowledged"

            # Real Redis 429 + Retry-After enforcement (2/min limit for this test scope)
            with caplog.at_level(logging.INFO, logger="autosoc.audit"):
                with patch.object(settings, "WEEK7_RATE_LIMIT_PER_MINUTE", 2):
                    r1 = c_sec.get(
                        "/api/v1/stats/pipeline",
                        headers={"Authorization": "Bearer tok-ro-48"},
                    )
                    r2 = c_sec.get(
                        "/api/v1/stats/pipeline",
                        headers={"Authorization": "Bearer tok-ro-48"},
                    )
                    r3 = c_sec.get(
                        "/api/v1/stats/pipeline",
                        headers={"Authorization": "Bearer tok-ro-48"},
                    )
                    assert r1.status_code == 200 and r2.status_code == 200
                    assert r3.status_code == 429
                    retry_after = int(r3.headers["Retry-After"])
                    assert 1 <= retry_after <= 60
                    assert any("rate_limit.exceeded" in rec.message for rec in caplog.records)

            # Redis outage on rate limiter -> RedisService fails open without crashing endpoint
            app_fail_open = create_app()
            app_fail_open.dependency_overrides[get_db] = _override_db
            app_fail_open.dependency_overrides[get_token_verifier] = lambda: _TestVerifier()
            app_fail_open.dependency_overrides[get_rate_limit_redis_service] = (
                lambda: outage_redis
            )
            c_fo = TestClient(app_fail_open)
            r_fo = c_fo.get(
                "/api/v1/stats/pipeline",
                headers={"Authorization": "Bearer tok-ro-48"},
            )
            assert r_fo.status_code == 200
        finally:
            if live_redis.client is not None and rl_keys_to_clean:
                try:
                    await live_redis.client.delete(*set(rl_keys_to_clean))
                except Exception:
                    pass
            await live_redis.close()
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_setup_and_run())
