"""
AutoSOC Day 28 Tests - Deterministic Security Event Detection Foundation
========================================================================
Covers both:
  1. Unit & Mocked Persistence/API Tests:
     - Rule registry discovery, duplicate guard, enabled filtering
     - All 4 deterministic rules (DET-AUTH-001, DET-AUTH-002, DET-DNS-001, DET-NET-001)
     - Non-matching thresholds, missing required fields, failed/unsupported/invalid isolation
     - Exact 300s sliding window boundaries and distinct multi-burst detection keys
     - Per-rule exception fault isolation and DetectionEngineProtocol conformance
     - No raw_payload leakage and no fabricated AI confidence field in DetectionResponse
     - Repeated evaluation deduplication, incremental burst merge, and SQL migration parity
     - API filtering, pagination, 422 validation, 404 missing detail, and DB rollback 500
  2. Live PostgreSQL + HTTP End-to-End Integration Test (isolated `day28-pg-test-*` rows
     cleaned up cleanly in `finally`; skips only if PostgreSQL is unreachable)
"""

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from main import create_app
from app.core.config import settings
from app.db.session import _init_db_schema, engine as global_db_engine, get_db
from app.detection.contracts import DetectionQueryParams, DetectionRuleDefinition, DetectionRuleTypeEnum
from app.detection.engine import DeterministicDetectionEngine
from app.detection.models import DetectionRecord
from app.detection.repository import (
    DetectionPersistenceError,
    _build_detection_filters,
    query_detections,
    upsert_detection,
)
from app.detection.rules import (
    DeterministicRule,
    RuleRegistry,
    build_default_rule_registry,
)
from app.detection.service import DetectionService
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.protocols import DetectionEngineProtocol
from app.events.validation import compute_raw_hash


def _iso_after(base: datetime, seconds: int) -> str:
    dt = base + timedelta(seconds=seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _norm_dict(
    *,
    timestamp: str,
    event_type: str,
    event_id: Optional[str] = None,
    host: Optional[str] = "sensor-host-01",
    user: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    destination_port: Optional[int] = None,
    domain: Optional[str] = None,
    normalization_status: str = "normalized",
) -> Dict[str, Any]:
    return {
        "event_id": event_id if event_id is not None else str(uuid4()),
        "timestamp": timestamp,
        "source_type": "auth" if event_type.startswith("auth.") else "zeek",
        "event_category": "auth" if event_type.startswith("auth.") else "network",
        "event_type": event_type,
        "host": host,
        "user": user,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "domain": domain,
        "normalization_status": normalization_status,
    }


class InMemoryDetectionSession:
    """Async session double supporting NormalizedEvent reads and DetectionRecord upserts."""

    def __init__(self, normalized_events: Optional[List[NormalizedEvent]] = None) -> None:
        self.normalized_events: List[NormalizedEvent] = list(normalized_events or [])
        self.detections: List[DetectionRecord] = []
        self._pending: Optional[Any] = None
        self._next_id = 1
        self.rolled_back = False

    async def scalars(self, stmt: Any) -> MagicMock:
        compiled = str(stmt)
        if "FROM normalized_events" in compiled:
            rows = [
                r
                for r in self.normalized_events
                if r.normalization_status in ("normalized", "normalized_with_warnings")
                and r.event_id is not None
                and r.event_timestamp is not None
            ]
            rows = sorted(rows, key=lambda r: (r.event_timestamp or "", r.id))
        else:
            rows = list(self.detections)
            params = stmt.compile().params
            # Apply basic parameterized filters when query_detections calls scalars()
            for k, val in params.items():
                if k.startswith("rule_id"):
                    rows = [r for r in rows if r.rule_id == val]
                elif k.startswith("severity"):
                    rows = [r for r in rows if r.severity == val]
                elif k.startswith("status"):
                    rows = [r for r in rows if r.status == val]
            rows = sorted(rows, key=lambda r: (r.created_at, r.id), reverse=True)
            offset_val = 0
            limit_val = len(rows)
            for k, val in params.items():
                if k.startswith("param_") and isinstance(val, int):
                    # SQLAlchemy binds LIMIT before OFFSET or vice versa depending on dialect
                    pass
            limit_clause = getattr(stmt, "_limit_clause", None)
            offset_clause = getattr(stmt, "_offset_clause", None)
            if offset_clause is not None and getattr(offset_clause, "value", None) is not None:
                offset_val = int(offset_clause.value)
            if limit_clause is not None and getattr(limit_clause, "value", None) is not None:
                limit_val = int(limit_clause.value)
            rows = rows[offset_val : offset_val + limit_val]
        res = MagicMock()
        res.all.return_value = rows
        return res

    async def scalar(self, stmt: Any) -> Any:
        compiled = str(stmt)
        params = stmt.compile().params
        if "count(" in compiled.lower():
            rows = list(self.detections)
            for k, val in params.items():
                if k.startswith("rule_id"):
                    rows = [r for r in rows if r.rule_id == val]
                elif k.startswith("severity"):
                    rows = [r for r in rows if r.severity == val]
                elif k.startswith("status"):
                    rows = [r for r in rows if r.status == val]
            return len(rows)
        if "WHERE detections.dedup_key" in compiled:
            target = next(iter(params.values()))
            for r in self.detections:
                if r.dedup_key == target:
                    return r
            return None
        if "WHERE detections.detection_id" in compiled:
            target = next(iter(params.values()))
            for r in self.detections:
                if r.detection_id == target:
                    return r
            return None
        return None

    def add(self, obj: Any) -> None:
        self._pending = obj

    async def commit(self) -> None:
        if isinstance(self._pending, DetectionRecord):
            if any(r.dedup_key == self._pending.dedup_key and r is not self._pending for r in self.detections):
                raise IntegrityError("INSERT", {}, Exception("uq_detections_dedup_key violation"))
            if self._pending not in self.detections:
                self._pending.id = self._next_id
                self._next_id += 1
                self.detections.append(self._pending)
            self._pending = None

    async def refresh(self, obj: Any) -> None:
        pass

    async def rollback(self) -> None:
        self._pending = None
        self.rolled_back = True


# ---------------------------------------------------------------------------
# 1. Registry & Pure Engine Tests
# ---------------------------------------------------------------------------


def test_rule_registry_discovery_and_duplicate_guard():
    registry = build_default_rule_registry()
    defs = registry.list_definitions()
    assert [d.rule_id for d in defs] == [
        "DET-AUTH-001",
        "DET-AUTH-002",
        "DET-DNS-001",
        "DET-NET-001",
    ]
    for d in defs:
        assert d.enabled is True
        assert 1 <= d.severity <= 5
        assert len(d.required_fields) >= 3
        assert d.description and d.matching_conditions

    with pytest.raises(ValueError, match="Duplicate"):
        registry.register(registry.get("DET-AUTH-001"))

    disabled_def = DetectionRuleDefinition(
        rule_id="DET-TEST-OFF",
        rule_name="Disabled Test Rule",
        description="Disabled rule excluded from enabled listing",
        severity=1,
        enabled=False,
        rule_type=DetectionRuleTypeEnum.SINGLE_EVENT,
        target_event_types=("network.dns",),
        required_fields=("event_id", "timestamp", "event_type"),
        matching_conditions="never runs when disabled",
    )
    registry.register(DeterministicRule(disabled_def, lambda _d, _e: []))
    assert [d.rule_id for d in registry.list_definitions(enabled_only=True)] == [
        "DET-AUTH-001",
        "DET-AUTH-002",
        "DET-DNS-001",
        "DET-NET-001",
    ]


def test_auth_dns_and_network_rules_match_and_respect_thresholds_and_isolation():
    base = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
    engine = DeterministicDetectionEngine()
    assert isinstance(engine, DetectionEngineProtocol)

    # 1. Auth IP brute force (5 failures same IP, distinct users -> fires ONLY DET-AUTH-001)
    auth_ip_events = [
        _norm_dict(
            timestamp=_iso_after(base, i * 10),
            event_type="auth.failure",
            source_ip="192.0.2.50",
            user=f"user{i}",
            host="bastion-01",
        )
        for i in range(5)
    ]
    # 2. Targeted account brute force (5 failures same user, distinct IPs -> fires ONLY DET-AUTH-002)
    auth_user_events = [
        _norm_dict(
            timestamp=_iso_after(base, i * 15),
            event_type="auth.failure",
            source_ip=f"198.51.100.{10 + i}",
            user="admin_ops",
            host="bastion-01",
        )
        for i in range(5)
    ]
    # Below threshold (4 failures) + non-failure logon should NEVER fire
    below_threshold_auth = [
        _norm_dict(
            timestamp=_iso_after(base, i * 10),
            event_type="auth.failure",
            source_ip="203.0.113.77",
            user="rare_user",
        )
        for i in range(4)
    ] + [
        _norm_dict(
            timestamp=_iso_after(base, 50),
            event_type="auth.logon",
            source_ip="203.0.113.77",
            user="rare_user",
        )
    ]
    # 3. Suspicious DNS (deep label chain + punycode) vs benign DNS
    dns_events = [
        _norm_dict(
            timestamp=_iso_after(base, 5),
            event_type="network.dns",
            source_ip="10.0.0.12",
            destination_ip="198.51.100.53",
            destination_port=53,
            domain="a.b.c.d.xn--tunnel-test.example.invalid",
        ),
        _norm_dict(
            timestamp=_iso_after(base, 6),
            event_type="network.dns",
            source_ip="10.0.0.12",
            destination_ip="198.51.100.53",
            destination_port=53,
            domain="normal.example.invalid",
        ),
    ]
    # 4. Repeated network connections (5 events to same destination_ip)
    net_events = [
        _norm_dict(
            timestamp=_iso_after(base, i * 20),
            event_type="network.connection",
            source_ip="10.0.0.99",
            destination_ip="203.0.113.200",
            destination_port=443,
        )
        for i in range(5)
    ]
    # Failed, unsupported, invalid timestamp, & missing required fields must NEVER fire
    ineligible_events = [
        _norm_dict(
            timestamp=_iso_after(base, i),
            event_type="auth.failure",
            source_ip="192.0.2.99",
            normalization_status="failed",
        )
        for i in range(6)
    ] + [
        _norm_dict(
            timestamp=_iso_after(base, i),
            event_type="auth.failure",
            source_ip="192.0.2.98",
            normalization_status="unsupported",
        )
        for i in range(6)
    ] + [
        _norm_dict(
            timestamp="not-a-timestamp",
            event_type="network.dns",
            domain="a.b.c.d.e.invalid",
        ),
        _norm_dict(
            timestamp=_iso_after(base, 1),
            event_type="network.dns",
            domain=None,
        ),
    ]

    all_events = (
        auth_ip_events
        + auth_user_events
        + below_threshold_auth
        + dns_events
        + net_events
        + ineligible_events
    )
    outcome = engine.evaluate_events(all_events)
    assert outcome.skipped_ineligible_events == 13
    assert outcome.evaluated_events == 23
    assert outcome.rules_executed == 4
    assert outcome.rule_errors == []

    by_rule = {c.rule_id: c for c in outcome.candidates}
    assert set(by_rule.keys()) == {
        "DET-AUTH-001",
        "DET-AUTH-002",
        "DET-DNS-001",
        "DET-NET-001",
    }
    assert len(outcome.candidates) == 4
    assert by_rule["DET-AUTH-001"].matched_event_count == 5
    assert by_rule["DET-AUTH-001"].source_ip == "192.0.2.50"
    assert by_rule["DET-AUTH-002"].matched_event_count == 5
    assert by_rule["DET-AUTH-002"].user == "admin_ops"
    assert by_rule["DET-DNS-001"].matched_event_count == 1
    assert by_rule["DET-DNS-001"].domain == "a.b.c.d.xn--tunnel-test.example.invalid"
    assert by_rule["DET-NET-001"].matched_event_count == 5
    assert by_rule["DET-NET-001"].destination_ip == "203.0.113.200"

    # DetectionEngineProtocol single-event async check
    single_hits = asyncio.run(engine.evaluate(dns_events[0], {}))
    assert len(single_hits) == 1
    assert single_hits[0]["rule_id"] == "DET-DNS-001"


def test_window_boundaries_multiple_bursts_and_fault_isolation():
    base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
    engine = DeterministicDetectionEngine()

    # Boundary miss: 1 event at 0s, gap of 301s, then 4 events at 301..304s -> never 5 inside 300s!
    no_burst = [
        _norm_dict(timestamp=_iso_after(base, 0), event_type="auth.failure", source_ip="192.0.2.10")
    ] + [
        _norm_dict(
            timestamp=_iso_after(base, 301 + i),
            event_type="auth.failure",
            source_ip="192.0.2.10",
        )
        for i in range(4)
    ]
    assert engine.evaluate_events(no_burst, rule_ids=["DET-AUTH-001"]).candidates == []

    # Exact 300s boundary + separate second burst later
    two_bursts = [
        _norm_dict(timestamp=_iso_after(base, s), event_type="auth.failure", source_ip="192.0.2.11")
        for s in (0, 60, 120, 180, 300)
    ] + [
        _norm_dict(timestamp=_iso_after(base, s), event_type="auth.failure", source_ip="192.0.2.11")
        for s in (400, 410, 420, 430, 440)
    ]
    res = engine.evaluate_events(two_bursts, rule_ids=["DET-AUTH-001"])
    assert len(res.candidates) == 2
    assert res.candidates[0].dedup_key != res.candidates[1].dedup_key

    # Fault isolation: broken rule must NOT halt healthy rules
    reg = build_default_rule_registry()
    broken_def = DetectionRuleDefinition(
        rule_id="DET-BROKEN-TEST",
        rule_name="Broken Test Rule",
        description="Simulates unexpected rule error",
        severity=1,
        enabled=True,
        rule_type=DetectionRuleTypeEnum.SINGLE_EVENT,
        target_event_types=("network.dns",),
        required_fields=("event_id", "timestamp", "event_type"),
        matching_conditions="raises RuntimeError",
    )

    def _boom(_d, _e):
        raise RuntimeError("sensitive internal trace must stay contained")

    reg.register(DeterministicRule(broken_def, _boom))
    fault_engine = DeterministicDetectionEngine(registry=reg)
    dns_hit = _norm_dict(
        timestamp=_iso_after(base, 5),
        event_type="network.dns",
        domain="sub1.sub2.sub3.sub4.example.invalid",
    )
    fault_out = fault_engine.evaluate_events([dns_hit])
    assert len(fault_out.rule_errors) == 1
    assert fault_out.rule_errors[0].rule_id == "DET-BROKEN-TEST"
    assert "RuntimeError" in fault_out.rule_errors[0].error
    assert len(fault_out.candidates) == 1
    assert fault_out.candidates[0].rule_id == "DET-DNS-001"


# ---------------------------------------------------------------------------
# 2. Mocked Persistence, Deduplication, API & Rollback Error Tests
# ---------------------------------------------------------------------------


def _orm_event(
    *,
    timestamp: str,
    event_type: str,
    host: str = "sensor-day28",
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    destination_port: Optional[int] = None,
    user_name: Optional[str] = None,
    domain: Optional[str] = None,
    normalization_status: str = "normalized",
) -> NormalizedEvent:
    ev_id = str(uuid4()) if normalization_status in ("normalized", "normalized_with_warnings") else None
    return NormalizedEvent(
        id=abs(hash(uuid4())) % 100000 + 1,
        event_id=ev_id,
        raw_envelope_id=1,
        ingestion_id=str(uuid4()),
        event_timestamp=timestamp if ev_id else None,
        source_type="auth" if event_type.startswith("auth.") else "zeek",
        sensor_id="sensor-day28",
        event_category="auth" if event_type.startswith("auth.") else "network",
        event_type=event_type if ev_id else None,
        host=host if ev_id else None,
        user_name=user_name,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        domain=domain,
        severity=2,
        event_metadata={"pipeline_version": "0.2.0"},
        normalization_status=normalization_status,
        normalization_errors=[],
        normalization_warnings=[],
    )


def test_api_evaluate_dedup_merge_filtering_pagination_and_migration_parity():
    base = datetime(2026, 12, 2, 14, 0, 0, tzinfo=timezone.utc)
    auth_rows = [
        _orm_event(
            timestamp=_iso_after(base, i * 10),
            event_type="auth.failure",
            source_ip="192.0.2.75",
            user_name="svc_acct",
        )
        for i in range(5)
    ]
    dns_row = _orm_event(
        timestamp=_iso_after(base, 120),
        event_type="network.dns",
        domain="xn--homograph.a.b.c.example.invalid",
    )
    failed_row = _orm_event(
        timestamp=_iso_after(base, 5),
        event_type="auth.failure",
        source_ip="192.0.2.99",
        normalization_status="failed",
    )
    session = InMemoryDetectionSession(auth_rows + [dns_row, failed_row])

    isolated_app = create_app()

    async def _override_db():
        yield session

    isolated_app.dependency_overrides[get_db] = _override_db
    client = TestClient(isolated_app, raise_server_exceptions=False)
    try:
        # 1. Rule discovery endpoint
        r_rules = client.get("/api/v1/detections/rules")
        assert r_rules.status_code == 200
        assert r_rules.json()["count"] == 4

        # 2. First evaluation creates 3 detections (DET-AUTH-001, DET-AUTH-002, DET-DNS-001)
        r_eval1 = client.post("/api/v1/detections/evaluate", json={})
        assert r_eval1.status_code == 200
        b1 = r_eval1.json()
        assert b1["evaluated_events"] == 6
        assert b1["matches_found"] == 3
        assert b1["created_count"] == 3
        assert b1["deduplicated_count"] == 0

        # Ensure response omits AI confidence & raw payloads
        for det in b1["detections"]:
            assert "confidence" not in det
            assert "raw_payload" not in det
            assert "raw_event" not in det
            assert len(det["evidence_event_ids"]) == det["matched_event_count"]
            assert len(det["evidence_refs"]) == det["matched_event_count"]

        # 3. Repeated evaluation over same events deduplicates cleanly (0 new rows!)
        r_eval2 = client.post("/api/v1/detections/evaluate", json={})
        assert r_eval2.status_code == 200
        b2 = r_eval2.json()
        assert b2["created_count"] == 0
        assert b2["deduplicated_count"] == 3
        assert len(session.detections) == 3

        # 4. Adding a 6th auth.failure in the same window updates existing burst in place
        session.normalized_events.append(
            _orm_event(
                timestamp=_iso_after(base, 60),
                event_type="auth.failure",
                source_ip="192.0.2.75",
                user_name="svc_acct",
            )
        )
        r_eval3 = client.post(
            "/api/v1/detections/evaluate",
            json={"rule_ids": ["DET-AUTH-001", "DET-AUTH-002"]},
        )
        assert r_eval3.status_code == 200
        b3 = r_eval3.json()
        assert b3["created_count"] == 0
        assert b3["updated_count"] == 2
        assert len(session.detections) == 3
        assert all(d["matched_event_count"] == 6 for d in b3["detections"])

        # 5. Pagination & filtering on GET /api/v1/detections
        r_page = client.get("/api/v1/detections", params={"limit": 2, "offset": 0})
        assert r_page.status_code == 200
        assert r_page.json()["total"] == 3
        assert r_page.json()["count"] == 2
        assert r_page.json()["has_more"] is True

        r_filt = client.get("/api/v1/detections", params={"rule_id": "DET-DNS-001", "severity": 2, "status": "open"})
        assert r_filt.status_code == 200
        assert r_filt.json()["total"] == 1
        target_det_id = r_filt.json()["items"][0]["detection_id"]

        # 6. Detail retrieval & missing ID 404
        r_det = client.get(f"/api/v1/detections/{target_det_id}")
        assert r_det.status_code == 200
        assert r_det.json()["detection_id"] == target_det_id
        assert client.get(f"/api/v1/detections/{uuid4()}").status_code == 404

        # 7. Invalid query parameters & evaluate payloads rejected cleanly with 422
        for bad_q in (
            {"limit": 0},
            {"offset": -1},
            {"severity": 6},
            {"status": "bogus"},
            {"start_time": "2026-12-02T14:00:00"},
            {"start_time": "2026-12-02T15:00:00Z", "end_time": "2026-12-02T14:00:00Z"},
            {"unknown_param": "abc"},
            {"sort_by": "dedup_key"},
        ):
            r_bad = client.get("/api/v1/detections", params=bad_q)
            assert r_bad.status_code == 422

        r_bad_eval = client.post(
            "/api/v1/detections/evaluate",
            json={"start_time": "not-a-date"},
        )
        assert r_bad_eval.status_code == 422
    finally:
        isolated_app.dependency_overrides.pop(get_db, None)

    # Confirm 005 + 006 + 014 migrations match DetectionRecord columns, indexes & constraints
    migrations_dir = Path(__file__).resolve().parent.parent / "app" / "db" / "migrations"
    sql_005 = (migrations_dir / "005_create_detections.sql").read_text(encoding="utf-8")
    sql_006 = (migrations_dir / "006_add_detection_lifecycle.sql").read_text(encoding="utf-8")
    sql_014 = (migrations_dir / "014_add_sch71_01_native_tenant_id_columns.sql").read_text(
        encoding="utf-8"
    )
    combined_ddl = sql_005 + "\n" + sql_006 + "\n" + sql_014
    for col in DetectionRecord.__table__.columns:
        assert col.name in combined_ddl
    for idx in DetectionRecord.__table__.indexes:
        assert idx.name in combined_ddl
    for constraint_name in (
        "uq_detections_detection_id",
        "uq_detections_dedup_key",
        "ck_detections_severity_range",
        "ck_detections_matched_count_pos",
        "ck_detections_status_valid",
    ):
        assert constraint_name in combined_ddl


def test_detection_db_rollback_and_sanitized_500():
    failing_session = AsyncMock()
    failing_session.scalar = AsyncMock(
        side_effect=OperationalError(
            "SELECT COUNT(*) FROM detections",
            {},
            Exception("postgresql://autosoc:secret_pw_day28@localhost:5432 failed"),
        )
    )
    failing_session.rollback = AsyncMock()

    isolated_app = create_app()

    async def _override_fail():
        yield failing_session

    isolated_app.dependency_overrides[get_db] = _override_fail
    client = TestClient(isolated_app, raise_server_exceptions=False)
    try:
        r500 = client.get(
            "/api/v1/detections",
            headers={"X-Request-ID": "day28-db-fail"},
        )
        assert r500.status_code == 500
        assert r500.json() == {"message": "Internal Server Error"}
        assert "secret_pw_day28" not in r500.text
        assert r500.headers["X-Request-ID"] == "day28-db-fail"
        failing_session.rollback.assert_awaited_once()

        r500_det = client.get(f"/api/v1/detections/{uuid4()}")
        assert r500_det.status_code == 500
        assert "secret_pw_day28" not in r500_det.text
        assert failing_session.rollback.await_count == 2
    finally:
        isolated_app.dependency_overrides.pop(get_db, None)


# ---------------------------------------------------------------------------
# 3. Live PostgreSQL + HTTP End-to-End Integration Test
# ---------------------------------------------------------------------------

_DAY28_SENSOR_PREFIX = "day28-pg-test-"


def _make_nullpool_factory():
    engine = create_async_engine(settings.async_database_uri, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
    )
    return engine, factory


async def _cleanup_day28_pg(event_ids: Optional[List[str]] = None) -> None:
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            # Remove detections referencing day28 temporary event_ids or host prefix
            await session.execute(
                delete(DetectionRecord).where(
                    DetectionRecord.host == f"{_DAY28_SENSOR_PREFIX}host"
                )
            )
            if event_ids:
                all_dets = (await session.scalars(select_all_detections_stmt())).all()
                target_set = set(event_ids)
                for det in all_dets:
                    if set(det.evidence_event_ids or []) & target_set:
                        await session.delete(det)
            await session.execute(
                delete(NormalizedEvent).where(
                    NormalizedEvent.sensor_id.like(f"{_DAY28_SENSOR_PREFIX}%")
                )
            )
            await session.execute(
                delete(RawEventEnvelope).where(
                    RawEventEnvelope.sensor_id.like(f"{_DAY28_SENSOR_PREFIX}%")
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


def select_all_detections_stmt():
    from sqlalchemy import select

    return select(DetectionRecord)


async def _seed_day28_pg() -> List[str]:
    base = datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc)
    fixtures = [
        {
            "sensor": f"{_DAY28_SENSOR_PREFIX}auth-{i}",
            "source_type": "auth",
            "event_id": str(uuid4()),
            "ts": _iso_after(base, i * 10),
            "event_category": "auth",
            "event_type": "auth.failure",
            "host": f"{_DAY28_SENSOR_PREFIX}host",
            "source_ip": "192.0.2.210",
            "user_name": "day28_brute_user",
            "domain": None,
            "status": "normalized",
        }
        for i in range(5)
    ] + [
        {
            "sensor": f"{_DAY28_SENSOR_PREFIX}dns-0",
            "source_type": "zeek",
            "event_id": str(uuid4()),
            "ts": _iso_after(base, 60),
            "event_category": "network",
            "event_type": "network.dns",
            "host": f"{_DAY28_SENSOR_PREFIX}host",
            "source_ip": "10.0.0.25",
            "user_name": None,
            "domain": "s1.s2.s3.s4.day28.invalid",
            "status": "normalized",
        },
        {
            "sensor": f"{_DAY28_SENSOR_PREFIX}failed-0",
            "source_type": "auth",
            "event_id": None,
            "ts": None,
            "event_category": None,
            "event_type": None,
            "host": None,
            "source_ip": "192.0.2.250",
            "user_name": None,
            "domain": None,
            "status": "failed",
        },
    ]

    seeded_event_ids: List[str] = []
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            for idx, fx in enumerate(fixtures):
                ing_id = str(uuid4())
                raw_payload = json.dumps({"day28_fixture": idx, "sensor": fx["sensor"]})
                raw = RawEventEnvelope(
                    ingestion_id=ing_id,
                    source_type=fx["source_type"],
                    sensor_id=fx["sensor"],
                    ingest_time="2026-12-02T15:05:00Z",
                    raw_hash=compute_raw_hash(raw_payload),
                    raw_payload=raw_payload,
                    payload_size_bytes=len(raw_payload.encode("utf-8")),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                session.add(raw)
                await session.flush()

                norm = NormalizedEvent(
                    event_id=fx["event_id"],
                    raw_envelope_id=raw.id,
                    ingestion_id=ing_id,
                    event_timestamp=fx["ts"],
                    source_type=fx["source_type"],
                    sensor_id=fx["sensor"],
                    event_category=fx["event_category"],
                    event_type=fx["event_type"],
                    host=fx["host"],
                    user_name=fx["user_name"],
                    source_ip=fx["source_ip"],
                    domain=fx["domain"],
                    severity=2,
                    event_metadata={"pipeline_version": "0.2.0"},
                    normalization_status=fx["status"],
                    normalization_errors=[],
                    normalization_warnings=[],
                )
                session.add(norm)
                if fx["event_id"]:
                    seeded_event_ids.append(fx["event_id"])
            await session.commit()
    finally:
        await engine.dispose()
    return seeded_event_ids


@pytest.fixture()
def live_postgres_day28():
    async def _prep():
        # Discard any stale pooled connections left behind by earlier closed event loops
        global_db_engine.sync_engine.dispose(close=False)
        try:
            await _init_db_schema()
        finally:
            await global_db_engine.dispose()
        await _cleanup_day28_pg()
        return await _seed_day28_pg()

    try:
        event_ids = asyncio.run(_prep())
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 28 tests: {exc}")
        return

    isolated_app = create_app()
    pg_engine, pg_factory = _make_nullpool_factory()

    async def _override_pg():
        async with pg_factory() as s:
            yield s

    isolated_app.dependency_overrides[get_db] = _override_pg
    try:
        with TestClient(isolated_app, raise_server_exceptions=False) as client:
            yield client, event_ids
    finally:
        isolated_app.dependency_overrides.pop(get_db, None)
        asyncio.run(pg_engine.dispose())
        asyncio.run(_cleanup_day28_pg(event_ids))


def test_live_postgres_day28_evaluate_dedup_query_and_detail(live_postgres_day28):
    client, seeded_event_ids = live_postgres_day28
    base_window_start = "2026-12-02T14:59:00Z"
    base_window_end = "2026-12-02T15:02:00Z"

    r_eval1 = client.post(
        "/api/v1/detections/evaluate",
        json={"start_time": base_window_start, "end_time": base_window_end},
    )
    assert r_eval1.status_code == 200
    body1 = r_eval1.json()
    assert body1["created_count"] == 3
    assert body1["matches_found"] == 3
    assert all(
        set(det["evidence_event_ids"]).issubset(set(seeded_event_ids))
        for det in body1["detections"]
    )

    # Re-evaluate -> idempotent deduplication in PostgreSQL
    r_eval2 = client.post(
        "/api/v1/detections/evaluate",
        json={"start_time": base_window_start, "end_time": base_window_end},
    )
    assert r_eval2.status_code == 200
    assert r_eval2.json()["created_count"] == 0
    assert r_eval2.json()["deduplicated_count"] == 3

    # Query filtered + paginated + detail
    r_list = client.get(
        "/api/v1/detections",
        params={"rule_id": "DET-AUTH-001", "status": "open", "limit": 10, "offset": 0},
    )
    assert r_list.status_code == 200
    items = r_list.json()["items"]
    assert any(d["source_ip"] == "192.0.2.210" for d in items)
    target_id = next(d["detection_id"] for d in items if d["source_ip"] == "192.0.2.210")

    r_detail = client.get(f"/api/v1/detections/{target_id}")
    assert r_detail.status_code == 200
    assert r_detail.json()["matched_event_count"] == 5
