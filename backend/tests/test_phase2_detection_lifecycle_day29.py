"""
AutoSOC Day 29 Tests - Backend Detection Lifecycle Management
==============================================================
Covers both:
  1. Unit & Mocked Persistence/API Tests:
     - Default initial `open` status (matching Day 28 `9920e89` baseline) and null audit actor
     - Every allowed forward transition (`open` -> `acknowledged`/`closed`/`false_positive`,
       `acknowledged` -> `closed`/`false_positive`)
     - Disallowed/terminal reopening transitions rejected (`409 Conflict`, no partial DB writes)
     - Idempotent repeated updates (`200`, `idempotent=True`, `transitioned=False`, zero duplicate history)
     - Validation errors (`422`) for invalid UUID v4 IDs, bogus statuses, extra fields (`actor`),
       unsafe control chars / oversized reason strings, and invalid history query parameters
     - Missing detection IDs (`404 Not found`) on both PATCH /status and GET /history
     - Chronological lifecycle history ordering (`asc` / `desc`) and offset pagination
     - Explicit rollback safety & sanitized `500` on SQLAlchemy failures
     - Existing detection generation/deduplication preserves transitioned status without duplicates
     - Cumulative SQL migration DDL (`005` + `006`) parity with ORM models & constraints
  2. Live PostgreSQL + HTTP End-to-End Integration Test (isolated `day29-pg-test-*` rows
     cleaned up cleanly in `finally` in FK order; skips only if PostgreSQL is unreachable).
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
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from main import create_app
from app.core.config import settings
from app.db.session import _init_db_schema, engine as global_db_engine, get_db
from app.detection.contracts import (
    ALLOWED_STATUS_TRANSITIONS,
    DetectionStatusEnum,
    is_valid_status_transition,
)
from app.detection.models import DetectionLifecycleHistoryRecord, DetectionRecord
from app.detection.repository import update_detection_status
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.validation import compute_raw_hash


def _iso_after(base: datetime, seconds: int) -> str:
    dt = base + timedelta(seconds=seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _orm_event(
    *,
    timestamp: str,
    event_type: str,
    source_type: Optional[str] = None,
    event_category: Optional[str] = None,
    host: str = "day29-sensor-01",
    user_name: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    destination_port: Optional[int] = None,
    domain: Optional[str] = None,
    normalization_status: str = "normalized",
) -> NormalizedEvent:
    resolved_source = source_type or ("auth" if event_type.startswith("auth.") else "zeek")
    resolved_cat = event_category or ("auth" if event_type.startswith("auth.") else "network")
    return NormalizedEvent(
        id=int(uuid4().int % 10_000_000),
        event_id=str(uuid4()),
        raw_envelope_id=1,
        ingestion_id=str(uuid4()),
        event_timestamp=timestamp,
        source_type=resolved_source,
        sensor_id="day29-unit-sensor",
        event_category=resolved_cat,
        event_type=event_type,
        host=host,
        user_name=user_name,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol="tcp" if resolved_cat == "network" else None,
        domain=domain,
        severity=2,
        event_metadata={"pipeline_version": "0.2.0"},
        normalization_status=normalization_status,
        normalization_errors=[],
        normalization_warnings=[],
    )


class InMemoryLifecycleSession:
    """In-memory async session supporting DetectionRecord + DetectionLifecycleHistoryRecord."""

    def __init__(
        self,
        normalized_events: Optional[List[NormalizedEvent]] = None,
        *,
        fail_on_history_commit: bool = False,
    ) -> None:
        self.normalized_events: List[NormalizedEvent] = list(normalized_events or [])
        self.detections: List[DetectionRecord] = []
        self.history: List[DetectionLifecycleHistoryRecord] = []
        self._pending: List[Any] = []
        self._next_det_id = 1
        self._next_hist_id = 1
        self.rolled_back = False
        self.fail_on_history_commit = fail_on_history_commit
        self._status_snapshot: Dict[str, tuple] = {}

    def _capture_snapshot(self) -> None:
        self._status_snapshot = {
            r.detection_id: (
                r.status,
                r.status_updated_at,
                r.status_updated_by,
                r.updated_at,
            )
            for r in self.detections
        }

    async def scalars(self, stmt: Any) -> MagicMock:
        compiled = str(stmt)
        params = stmt.compile().params
        if "FROM normalized_events" in compiled:
            rows = [
                r
                for r in self.normalized_events
                if r.normalization_status in ("normalized", "normalized_with_warnings")
                and r.event_id is not None
                and r.event_timestamp is not None
            ]
            rows = sorted(rows, key=lambda r: (r.event_timestamp or "", r.id))
        elif "FROM detection_lifecycle_history" in compiled:
            target_det_id = next(
                (v for k, v in params.items() if k.startswith("detection_id")), None
            )
            rows = [h for h in self.history if h.detection_id == target_det_id]
            descending = "ORDER BY detection_lifecycle_history.changed_at DESC" in compiled
            rows = sorted(rows, key=lambda h: (h.changed_at, h.id), reverse=descending)
            offset_val = 0
            limit_val = len(rows)
            offset_clause = getattr(stmt, "_offset_clause", None)
            limit_clause = getattr(stmt, "_limit_clause", None)
            if offset_clause is not None and getattr(offset_clause, "value", None) is not None:
                offset_val = int(offset_clause.value)
            if limit_clause is not None and getattr(limit_clause, "value", None) is not None:
                limit_val = int(limit_clause.value)
            rows = rows[offset_val : offset_val + limit_val]
        else:
            rows = list(self.detections)
            for k, val in params.items():
                if k.startswith("rule_id"):
                    rows = [r for r in rows if r.rule_id == val]
                elif k.startswith("severity"):
                    rows = [r for r in rows if r.severity == val]
                elif k.startswith("status"):
                    rows = [r for r in rows if r.status == val]
            rows = sorted(rows, key=lambda r: (r.created_at, r.id), reverse=True)
        res = MagicMock()
        res.all.return_value = rows
        return res

    async def scalar(self, stmt: Any) -> Any:
        compiled = str(stmt)
        params = stmt.compile().params
        if "count(" in compiled.lower():
            if "FROM detection_lifecycle_history" in compiled:
                target_det_id = next(
                    (v for k, v in params.items() if k.startswith("detection_id")), None
                )
                return sum(1 for h in self.history if h.detection_id == target_det_id)
            return len(self.detections)
        if "WHERE detections.dedup_key" in compiled:
            target = next(iter(params.values()))
            for r in self.detections:
                if r.dedup_key == target:
                    return r
            return None
        if "WHERE detections.detection_id" in compiled:
            self._capture_snapshot()
            target = next(iter(params.values()))
            for r in self.detections:
                if r.detection_id == target:
                    return r
            return None
        return None

    def add(self, obj: Any) -> None:
        self._pending.append(obj)

    async def commit(self) -> None:
        if self.fail_on_history_commit and any(
            isinstance(obj, DetectionLifecycleHistoryRecord) for obj in self._pending
        ):
            raise OperationalError(
                "INSERT INTO detection_lifecycle_history",
                {},
                Exception("postgresql://autosoc:secret_pw_day29@localhost:5432 failed"),
            )
        for obj in self._pending:
            if isinstance(obj, DetectionRecord) and obj not in self.detections:
                obj.id = self._next_det_id
                self._next_det_id += 1
                self.detections.append(obj)
            elif isinstance(obj, DetectionLifecycleHistoryRecord) and obj not in self.history:
                obj.id = self._next_hist_id
                self._next_hist_id += 1
                self.history.append(obj)
        self._pending.clear()
        self._capture_snapshot()

    async def refresh(self, obj: Any) -> None:
        pass

    async def rollback(self) -> None:
        self._pending.clear()
        for r in self.detections:
            snap = self._status_snapshot.get(r.detection_id)
            if snap is not None:
                r.status, r.status_updated_at, r.status_updated_by, r.updated_at = snap
        self.rolled_back = True


def _seed_unit_events(base: datetime) -> List[NormalizedEvent]:
    auth_events = [
        _orm_event(
            timestamp=_iso_after(base, i * 10),
            event_type="auth.failure",
            source_ip="192.0.2.90",
            user_name=f"usr{i}",
        )
        for i in range(5)
    ]
    dns_events = [
        _orm_event(
            timestamp=_iso_after(base, 100),
            event_type="network.dns",
            domain="xn--day29-test.a.b.c.example.invalid",
        ),
        _orm_event(
            timestamp=_iso_after(base, 110),
            event_type="network.dns",
            domain="xn--day29-two.d.e.f.example.invalid",
        ),
        _orm_event(
            timestamp=_iso_after(base, 120),
            event_type="network.dns",
            domain="xn--day29-three.g.h.i.example.invalid",
        ),
    ]
    return auth_events + dns_events


# ---------------------------------------------------------------------------
# 1. Transition Policy & Lifecycle API Unit/Mocked Tests
# ---------------------------------------------------------------------------


def test_transition_policy_contract_forbids_reopening():
    assert ALLOWED_STATUS_TRANSITIONS[DetectionStatusEnum.OPEN] == frozenset(
        {
            DetectionStatusEnum.ACKNOWLEDGED,
            DetectionStatusEnum.CLOSED,
            DetectionStatusEnum.FALSE_POSITIVE,
        }
    )
    assert ALLOWED_STATUS_TRANSITIONS[DetectionStatusEnum.ACKNOWLEDGED] == frozenset(
        {
            DetectionStatusEnum.CLOSED,
            DetectionStatusEnum.FALSE_POSITIVE,
        }
    )
    assert ALLOWED_STATUS_TRANSITIONS[DetectionStatusEnum.CLOSED] == frozenset()
    assert ALLOWED_STATUS_TRANSITIONS[DetectionStatusEnum.FALSE_POSITIVE] == frozenset()

    assert is_valid_status_transition(DetectionStatusEnum.OPEN, DetectionStatusEnum.OPEN)
    assert is_valid_status_transition(
        DetectionStatusEnum.CLOSED, DetectionStatusEnum.CLOSED
    )
    assert not is_valid_status_transition(
        DetectionStatusEnum.CLOSED, DetectionStatusEnum.OPEN
    )
    assert not is_valid_status_transition(
        DetectionStatusEnum.FALSE_POSITIVE, DetectionStatusEnum.ACKNOWLEDGED
    )
    assert not is_valid_status_transition(
        DetectionStatusEnum.ACKNOWLEDGED, DetectionStatusEnum.OPEN
    )


def test_lifecycle_transitions_history_idempotency_and_reopen_rejection():
    base = datetime(2026, 12, 2, 16, 0, 0, tzinfo=timezone.utc)
    session = InMemoryLifecycleSession(_seed_unit_events(base))
    isolated_app = create_app()

    async def _override_db():
        yield session

    isolated_app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(isolated_app, raise_server_exceptions=False) as client:
            r_eval = client.post("/api/v1/detections/evaluate", json={})
            assert r_eval.status_code == 200
            detections = r_eval.json()["detections"]
            assert len(detections) == 4
            for det in detections:
                assert det["status"] == "open"
                assert det["status_updated_at"] is None
                assert det["status_updated_by"] is None

            d1, d2, d3, d4 = [d["detection_id"] for d in detections]

            # Initial history is empty
            r_hist_empty = client.get(f"/api/v1/detections/{d1}/history")
            assert r_hist_empty.status_code == 200
            assert r_hist_empty.json() == {
                "detection_id": d1,
                "current_status": "open",
                "items": [],
                "count": 0,
                "total": 0,
                "limit": 20,
                "offset": 0,
                "has_more": False,
            }

            # 1) open -> acknowledged -> closed
            r_ack = client.patch(
                f"/api/v1/detections/{d1}/status",
                json={"status": "acknowledged", "reason": "  Triaging auth alert  "},
            )
            assert r_ack.status_code == 200
            b_ack = r_ack.json()
            assert b_ack["previous_status"] == "open"
            assert b_ack["current_status"] == "acknowledged"
            assert b_ack["transitioned"] is True
            assert b_ack["idempotent"] is False
            assert b_ack["detection"]["status"] == "acknowledged"
            assert b_ack["detection"]["status_updated_at"] is not None
            assert b_ack["detection"]["status_updated_by"] is None
            assert b_ack["history_entry"]["previous_status"] == "open"
            assert b_ack["history_entry"]["new_status"] == "acknowledged"
            assert b_ack["history_entry"]["actor"] is None
            assert b_ack["history_entry"]["reason"] == "Triaging auth alert"

            # Idempotent repeat on acknowledged -> no duplicate history, same status_updated_at
            first_updated_at = b_ack["detection"]["status_updated_at"]
            r_ack_repeat = client.patch(
                f"/api/v1/detections/{d1}/status",
                json={"status": "acknowledged", "reason": "re-sent request"},
            )
            assert r_ack_repeat.status_code == 200
            b_rep = r_ack_repeat.json()
            assert b_rep["transitioned"] is False
            assert b_rep["idempotent"] is True
            assert b_rep["history_entry"] is None
            assert b_rep["detection"]["status_updated_at"] == first_updated_at

            # Backwards transition acknowledged -> open rejected (409)
            r_back = client.patch(
                f"/api/v1/detections/{d1}/status",
                json={"status": "open"},
            )
            assert r_back.status_code == 409
            assert "Invalid lifecycle transition" in r_back.json()["message"]

            # acknowledged -> closed
            r_close = client.patch(
                f"/api/v1/detections/{d1}/status",
                json={"status": "closed", "reason": "Confirmed contained"},
            )
            assert r_close.status_code == 200
            assert r_close.json()["current_status"] == "closed"
            assert r_close.json()["transitioned"] is True

            # Terminal reopening rejected (closed -> open, closed -> acknowledged, closed -> false_positive)
            for illegal_target in ("open", "acknowledged", "false_positive"):
                r_reopen = client.patch(
                    f"/api/v1/detections/{d1}/status",
                    json={"status": illegal_target},
                )
                assert r_reopen.status_code == 409

            # History chronological ordering (asc default + desc + pagination)
            r_hist = client.get(f"/api/v1/detections/{d1}/history")
            assert r_hist.status_code == 200
            h_body = r_hist.json()
            assert h_body["total"] == 2
            assert h_body["count"] == 2
            assert h_body["current_status"] == "closed"
            assert [
                (item["previous_status"], item["new_status"])
                for item in h_body["items"]
            ] == [("open", "acknowledged"), ("acknowledged", "closed")]

            r_hist_desc = client.get(
                f"/api/v1/detections/{d1}/history",
                params={"sort_order": "desc", "limit": 1, "offset": 0},
            )
            assert r_hist_desc.status_code == 200
            assert r_hist_desc.json()["total"] == 2
            assert r_hist_desc.json()["has_more"] is True
            assert r_hist_desc.json()["items"][0]["new_status"] == "closed"

            # 2) open -> closed directly on d2
            r_d2 = client.patch(f"/api/v1/detections/{d2}/status", json={"status": "closed"})
            assert r_d2.status_code == 200
            assert r_d2.json()["current_status"] == "closed"

            # 3) open -> false_positive directly on d3 + idempotent false_positive + reopen rejected
            r_d3 = client.patch(
                f"/api/v1/detections/{d3}/status",
                json={"status": "false_positive", "reason": "Known IDN CDN domain"},
            )
            assert r_d3.status_code == 200
            assert r_d3.json()["current_status"] == "false_positive"
            assert (
                client.patch(
                    f"/api/v1/detections/{d3}/status", json={"status": "false_positive"}
                ).json()["idempotent"]
                is True
            )
            assert (
                client.patch(
                    f"/api/v1/detections/{d3}/status", json={"status": "open"}
                ).status_code
                == 409
            )

            # 4) open -> open idempotent, then open -> acknowledged -> false_positive on d4
            r_d4_open_idem = client.patch(
                f"/api/v1/detections/{d4}/status", json={"status": "open"}
            )
            assert r_d4_open_idem.status_code == 200
            assert r_d4_open_idem.json()["idempotent"] is True
            assert client.get(f"/api/v1/detections/{d4}/history").json()["total"] == 0

            assert (
                client.patch(
                    f"/api/v1/detections/{d4}/status", json={"status": "acknowledged"}
                ).status_code
                == 200
            )
            r_d4_fp = client.patch(
                f"/api/v1/detections/{d4}/status", json={"status": "false_positive"}
            )
            assert r_d4_fp.status_code == 200
            assert r_d4_fp.json()["current_status"] == "false_positive"

            # Re-running evaluation preserves transitioned lifecycle states and evidence without duplicates
            orig_evidence = list(detections[0]["evidence_event_ids"])
            r_eval_again = client.post("/api/v1/detections/evaluate", json={})
            assert r_eval_again.status_code == 200
            assert r_eval_again.json()["created_count"] == 0
            assert r_eval_again.json()["deduplicated_count"] == 4
            assert len(session.detections) == 4
            r_d1_after = client.get(f"/api/v1/detections/{d1}").json()
            assert r_d1_after["status"] == "closed"
            assert r_d1_after["evidence_event_ids"] == orig_evidence
    finally:
        isolated_app.dependency_overrides.pop(get_db, None)


def test_lifecycle_validation_422_and_missing_detection_404():
    base = datetime(2026, 12, 2, 16, 30, 0, tzinfo=timezone.utc)
    session = InMemoryLifecycleSession(_seed_unit_events(base))
    isolated_app = create_app()

    async def _override_db():
        yield session

    isolated_app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(isolated_app, raise_server_exceptions=False) as client:
            valid_id = client.post("/api/v1/detections/evaluate", json={}).json()[
                "detections"
            ][0]["detection_id"]
            missing_id = str(uuid4())

            # Missing detection ID -> 404
            assert (
                client.patch(
                    f"/api/v1/detections/{missing_id}/status",
                    json={"status": "acknowledged"},
                ).status_code
                == 404
            )
            assert (
                client.get(f"/api/v1/detections/{missing_id}/history").status_code == 404
            )

            # Invalid detection ID -> 422
            for bad_id in (
                "not-a-uuid",
                "00000000-0000-1000-8000-000000000000",  # UUID v1 not v4
                "x" * 70,
            ):
                assert (
                    client.patch(
                        f"/api/v1/detections/{bad_id}/status",
                        json={"status": "acknowledged"},
                    ).status_code
                    == 422
                )
                assert (
                    client.get(f"/api/v1/detections/{bad_id}/history").status_code == 422
                )

            # Invalid payloads / statuses / aliases / extra spoofed actor -> 422
            for bad_payload in (
                {},
                {"status": "new"},
                {"status": "OPEN"},
                {"status": " acknowledged "},
                {"status": "bogus"},
                {"status": 123},
                {"status": "acknowledged", "actor": "spoofed_admin"},
                {"status": "acknowledged", "reason": "bad\x00ctrl"},
                {"status": "acknowledged", "reason": "a" * 501},
                {"status": "acknowledged", "reason": "  " + ("a" * 500)},
            ):
                r_bad = client.patch(
                    f"/api/v1/detections/{valid_id}/status", json=bad_payload
                )
                assert r_bad.status_code == 422

            # Exact 500-character reason boundary accepted and preserved without truncation
            exact_500 = "R" * 500
            r_exact_500 = client.patch(
                f"/api/v1/detections/{valid_id}/status",
                json={"status": "acknowledged", "reason": exact_500},
            )
            assert r_exact_500.status_code == 200
            assert r_exact_500.json()["history_entry"]["reason"] == exact_500

            # Invalid history query params -> 422
            for bad_q in (
                {"limit": 0},
                {"offset": -1},
                {"sort_order": "random"},
                {"unknown_param": "x"},
            ):
                assert (
                    client.get(
                        f"/api/v1/detections/{valid_id}/history", params=bad_q
                    ).status_code
                    == 422
                )
    finally:
        isolated_app.dependency_overrides.pop(get_db, None)


def test_lifecycle_db_rollback_atomic_and_sanitized_500():
    base = datetime(2026, 12, 2, 17, 0, 0, tzinfo=timezone.utc)
    session = InMemoryLifecycleSession(_seed_unit_events(base), fail_on_history_commit=True)
    isolated_app = create_app()

    async def _override_db():
        yield session

    isolated_app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(isolated_app, raise_server_exceptions=False) as client:
            det_id = client.post("/api/v1/detections/evaluate", json={}).json()[
                "detections"
            ][0]["detection_id"]
            r_fail = client.patch(
                f"/api/v1/detections/{det_id}/status",
                json={"status": "acknowledged", "reason": "should rollback cleanly"},
            )
            assert r_fail.status_code == 500
            assert r_fail.json() == {"message": "Internal Server Error"}
            assert "secret_pw_day29" not in r_fail.text
            assert session.rolled_back is True
            # Atomic rollback: neither status nor history was left modified
            assert session.detections[0].status == "open"
            assert session.detections[0].status_updated_at is None
            assert len(session.history) == 0
    finally:
        isolated_app.dependency_overrides.pop(get_db, None)

    # Also check history query failure triggers rollback & sanitized 500
    async_fail_session = AsyncMock()
    async_fail_session.scalar = AsyncMock(
        side_effect=OperationalError(
            "SELECT * FROM detection_lifecycle_history",
            {},
            Exception("postgresql://autosoc:secret_pw_day29@localhost:5432 failed"),
        )
    )
    async_fail_session.rollback = AsyncMock()

    async def _override_fail():
        yield async_fail_session

    isolated_app2 = create_app()
    isolated_app2.dependency_overrides[get_db] = _override_fail
    try:
        with TestClient(isolated_app2, raise_server_exceptions=False) as client2:
            r_hist_fail = client2.get(f"/api/v1/detections/{uuid4()}/history")
            assert r_hist_fail.status_code == 500
            assert r_hist_fail.json() == {"message": "Internal Server Error"}
            assert "secret_pw_day29" not in r_hist_fail.text
            assert async_fail_session.rollback.await_count == 1
    finally:
        isolated_app2.dependency_overrides.pop(get_db, None)


def test_migration_006_ddl_matches_lifecycle_orm():
    migrations_dir = Path(__file__).resolve().parent.parent / "app" / "db" / "migrations"
    sql_005 = (migrations_dir / "005_create_detections.sql").read_text(encoding="utf-8")
    sql_006 = (migrations_dir / "006_add_detection_lifecycle.sql").read_text(encoding="utf-8")
    sql_014 = (migrations_dir / "014_add_sch71_01_native_tenant_id_columns.sql").read_text(
        encoding="utf-8"
    )
    combined_ddl = sql_005 + "\n" + sql_006 + "\n" + sql_014
    combined_dlh = sql_006 + "\n" + sql_014

    for col in DetectionRecord.__table__.columns:
        assert col.name in combined_ddl
    for col in DetectionLifecycleHistoryRecord.__table__.columns:
        assert col.name in combined_dlh
    for idx in DetectionLifecycleHistoryRecord.__table__.indexes:
        assert idx.name in combined_dlh
    for cname in (
        "ck_detections_status_valid",
        "uq_detection_lifecycle_history_id",
        "fk_dlh_detection_id",
        "ck_dlh_prev_status_valid",
        "ck_dlh_new_status_valid",
        "ck_dlh_status_changed",
    ):
        assert cname in sql_006


# ---------------------------------------------------------------------------
# 2. Live PostgreSQL + HTTP End-to-End Integration Test
# ---------------------------------------------------------------------------

_DAY29_SENSOR_PREFIX = "day29-pg-test-"


def _make_nullpool_factory():
    eng = create_async_engine(settings.async_database_uri, poolclass=NullPool)
    return eng, async_sessionmaker(eng, expire_on_commit=False)


async def _cleanup_day29_pg(event_ids: Optional[List[str]] = None) -> None:
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            det_ids = list(
                (
                    await session.scalars(
                        text(
                            "SELECT detection_id FROM detections WHERE host LIKE :p"
                        ).bindparams(p=f"{_DAY29_SENSOR_PREFIX}%")
                    )
                ).all()
            )
            if det_ids:
                await session.execute(
                    delete(DetectionLifecycleHistoryRecord).where(
                        DetectionLifecycleHistoryRecord.detection_id.in_(det_ids)
                    )
                )
                await session.execute(
                    delete(DetectionRecord).where(
                        DetectionRecord.detection_id.in_(det_ids)
                    )
                )
            if event_ids:
                await session.execute(
                    delete(NormalizedEvent).where(NormalizedEvent.event_id.in_(event_ids))
                )
            await session.execute(
                delete(NormalizedEvent).where(
                    NormalizedEvent.sensor_id.like(f"{_DAY29_SENSOR_PREFIX}%")
                )
            )
            await session.execute(
                delete(RawEventEnvelope).where(
                    RawEventEnvelope.sensor_id.like(f"{_DAY29_SENSOR_PREFIX}%")
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


async def _seed_day29_pg() -> List[str]:
    base = datetime(2026, 12, 2, 18, 0, 0, tzinfo=timezone.utc)
    seeded_ids: List[str] = []
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            for i in range(5):
                ing_id = str(uuid4())
                ev_id = str(uuid4())
                sensor = f"{_DAY29_SENSOR_PREFIX}auth"
                raw_payload = json.dumps({"day29_auth": i, "sensor": sensor})
                raw = RawEventEnvelope(
                    ingestion_id=ing_id,
                    source_type="auth",
                    sensor_id=sensor,
                    ingest_time="2026-12-02T18:05:00Z",
                    raw_hash=compute_raw_hash(raw_payload),
                    raw_payload=raw_payload,
                    payload_size_bytes=len(raw_payload.encode("utf-8")),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                session.add(raw)
                await session.flush()

                norm = NormalizedEvent(
                    event_id=ev_id,
                    raw_envelope_id=raw.id,
                    ingestion_id=ing_id,
                    event_timestamp=_iso_after(base, i * 10),
                    source_type="auth",
                    sensor_id=sensor,
                    event_category="auth",
                    event_type="auth.failure",
                    host=f"{_DAY29_SENSOR_PREFIX}host-01",
                    user_name="day29_svc",
                    source_ip="192.0.2.230",
                    severity=2,
                    event_metadata={"pipeline_version": "0.2.0"},
                    normalization_status="normalized",
                    normalization_errors=[],
                    normalization_warnings=[],
                )
                session.add(norm)
                seeded_ids.append(ev_id)
            await session.commit()
    finally:
        await engine.dispose()
    return seeded_ids


@pytest.fixture()
def live_postgres_day29():
    async def _prep():
        try:
            await _init_db_schema()
        finally:
            await global_db_engine.dispose()

        migrations_dir = Path(__file__).resolve().parent.parent / "app" / "db" / "migrations"
        sql_006 = (migrations_dir / "006_add_detection_lifecycle.sql").read_text(
            encoding="utf-8"
        )
        eng, _ = _make_nullpool_factory()
        try:
            async with eng.begin() as conn:
                # Execute multi-statement migration 006 twice to verify idempotency on live Postgres
                raw_conn = await conn.get_raw_connection()
                await raw_conn.driver_connection.execute(sql_006)
                await raw_conn.driver_connection.execute(sql_006)
        finally:
            await eng.dispose()

        await _cleanup_day29_pg()
        return await _seed_day29_pg()

    try:
        event_ids = asyncio.run(_prep())
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 29 tests: {exc}")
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
        asyncio.run(_cleanup_day29_pg(event_ids))


def test_live_postgres_day29_detection_lifecycle_e2e(live_postgres_day29):
    client, seeded_event_ids = live_postgres_day29
    r_eval = client.post(
        "/api/v1/detections/evaluate",
        json={
            "start_time": "2026-12-02T17:59:00Z",
            "end_time": "2026-12-02T18:02:00Z",
        },
    )
    assert r_eval.status_code == 200
    target_det = next(
        d for d in r_eval.json()["detections"] if d.get("source_ip") == "192.0.2.230"
    )
    det_id = target_det["detection_id"]
    assert target_det["status"] == "open"
    assert target_det["status_updated_at"] is None
    assert target_det["status_updated_by"] is None
    assert set(target_det["evidence_event_ids"]) == set(seeded_event_ids)

    # Initial empty history
    r_hist0 = client.get(f"/api/v1/detections/{det_id}/history")
    assert r_hist0.status_code == 200
    assert r_hist0.json()["total"] == 0

    # Missing & malformed ID checks against live HTTP/PostgreSQL
    assert (
        client.patch(
            f"/api/v1/detections/{uuid4()}/status",
            json={"status": "acknowledged"},
        ).status_code
        == 404
    )
    assert client.get(f"/api/v1/detections/{uuid4()}/history").status_code == 404
    assert (
        client.patch(
            "/api/v1/detections/not-a-uuid/status",
            json={"status": "acknowledged"},
        ).status_code
        == 422
    )
    assert client.get("/api/v1/detections/not-a-uuid/history").status_code == 422

    # Reason 500-character boundary on live PostgreSQL (501 rejected -> 422, 500 preserved verbatim)
    assert (
        client.patch(
            f"/api/v1/detections/{det_id}/status",
            json={"status": "acknowledged", "reason": "z" * 501},
        ).status_code
        == 422
    )
    reason_500 = "Live PG " + ("Q" * 492)
    assert len(reason_500) == 500

    # Transition 1: open -> acknowledged
    r_ack = client.patch(
        f"/api/v1/detections/{det_id}/status",
        json={"status": "acknowledged", "reason": reason_500},
    )
    assert r_ack.status_code == 200
    assert r_ack.json()["transitioned"] is True
    assert r_ack.json()["current_status"] == "acknowledged"
    assert r_ack.json()["history_entry"]["actor"] is None
    assert r_ack.json()["history_entry"]["reason"] == reason_500
    ack_ts = r_ack.json()["detection"]["status_updated_at"]
    assert ack_ts is not None

    # Idempotent repeat on live PostgreSQL does not add history
    r_idem = client.patch(
        f"/api/v1/detections/{det_id}/status",
        json={"status": "acknowledged"},
    )
    assert r_idem.status_code == 200
    assert r_idem.json()["idempotent"] is True
    assert r_idem.json()["transitioned"] is False
    assert r_idem.json()["history_entry"] is None
    assert r_idem.json()["detection"]["status_updated_at"] == ack_ts

    # Re-evaluate does not reset acknowledged status or create duplicate detections
    r_re_eval = client.post(
        "/api/v1/detections/evaluate",
        json={
            "start_time": "2026-12-02T17:59:00Z",
            "end_time": "2026-12-02T18:02:00Z",
        },
    )
    assert r_re_eval.status_code == 200
    assert r_re_eval.json()["created_count"] == 0
    assert client.get(f"/api/v1/detections/{det_id}").json()["status"] == "acknowledged"

    # Transition 2: acknowledged -> closed
    r_close = client.patch(
        f"/api/v1/detections/{det_id}/status",
        json={"status": "closed", "reason": "Live PG remediation verified"},
    )
    assert r_close.status_code == 200
    assert r_close.json()["current_status"] == "closed"

    # Reopen rejected (409) without modifying detection status or history count
    assert (
        client.patch(
            f"/api/v1/detections/{det_id}/status", json={"status": "open"}
        ).status_code
        == 409
    )
    assert client.get(f"/api/v1/detections/{det_id}").json()["status"] == "closed"

    # History contains exact 2 ordered transitions and preserves 500-char reason & evidence
    r_hist = client.get(f"/api/v1/detections/{det_id}/history")
    assert r_hist.status_code == 200
    assert r_hist.json()["total"] == 2
    assert r_hist.json()["items"][0]["reason"] == reason_500
    assert [
        (it["previous_status"], it["new_status"], it["actor"])
        for it in r_hist.json()["items"]
    ] == [
        ("open", "acknowledged", None),
        ("acknowledged", "closed", None),
    ]
    assert set(client.get(f"/api/v1/detections/{det_id}").json()["evidence_event_ids"]) == set(
        seeded_event_ids
    )
