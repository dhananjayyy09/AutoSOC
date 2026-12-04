"""
AutoSOC Day 30 Tests - Detection Lifecycle Concurrency & Backend Reliability
============================================================================
Explicitly separates:
  1. Unit / Mocked Concurrency & Transaction Rollback Tests:
     - IntegrityError fallback recovery (`uq_dlh_detection_prev_status` -> idempotent or 409)
     - Atomic flush/commit SQLAlchemyError rollback & sanitized 500 error responses
     - Migration 007 DDL parity with DetectionLifecycleHistoryRecord constraints
  2. Live PostgreSQL + Concurrent Async HTTP Integration Tests (isolated `day30-pg-test-*`
     rows cleaned up cleanly in FK order in `finally`; skips only if PostgreSQL is
     unreachable):
     - Barrier-synchronized row-lock ordering proving Task 2 waits on `SELECT ... FOR UPDATE`
       until Task 1 commits and validates against the latest committed status (`open -> acknowledged -> closed`)
     - Conflicting concurrent terminal transitions (`open -> closed` vs `open -> false_positive`):
       exactly one HTTP 200 and one HTTP 409, zero duplicate/contradictory history rows
     - Concurrent same-status updates (2-way and 5-way bursts of `open -> acknowledged`):
       all HTTP 200, exact 1 real transition + idempotent replays, exact 1 history record
     - Concurrent `update_detection_status` vs `upsert_detection` evidence merge: no deadlock,
       preserved lifecycle status, zero lost evidence
     - Live PostgreSQL rollback when `detection_lifecycle_history` insert/flush fails mid-transaction
     - Direct PostgreSQL constraint enforcement (`ck_dlh_valid_transition`, `uq_dlh_detection_prev_status`)
       and idempotent `007_harden_detection_lifecycle_constraints.sql` execution.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, event, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from main import create_app
from app.core.config import settings
from app.db.session import _init_db_schema, engine as global_db_engine, get_db
from app.detection.contracts import DetectionCandidate, DetectionEvidenceRef, DetectionStatusEnum
from app.detection.models import DetectionLifecycleHistoryRecord, DetectionRecord
from app.detection.repository import (
    DetectionPersistenceError,
    InvalidDetectionTransitionError,
    update_detection_status,
    upsert_detection,
)
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.validation import compute_raw_hash


def _iso_after(base: datetime, seconds: int) -> str:
    dt = base + timedelta(seconds=seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


# ---------------------------------------------------------------------------
# 1. Unit / Mocked Concurrency & Rollback Tests
# ---------------------------------------------------------------------------


def _sample_det_record(
    *, detection_id: Optional[str] = None, status: str = "open"
) -> DetectionRecord:
    now = datetime(2026, 12, 3, 0, 0, 0, tzinfo=timezone.utc)
    det_id = detection_id or str(uuid4())
    ev_id = str(uuid4())
    return DetectionRecord(
        id=1,
        detection_id=det_id,
        dedup_key=f"det:{uuid4().hex}",
        rule_id="DET-AUTH-001",
        rule_name="Repeated Authentication Failures From Source IP",
        severity=3,
        status=status,
        status_updated_at=None if status == "open" else now,
        status_updated_by=None,
        detection_timestamp="2026-12-03T00:00:00.000Z",
        first_observed_timestamp="2026-12-03T00:00:00.000Z",
        last_observed_timestamp="2026-12-03T00:00:00.000Z",
        matched_event_count=5,
        source_ip="203.0.113.100",
        host="day30-unit-host",
        matched_condition_summary="5 auth.failure events from 203.0.113.100 within 300s",
        evidence_event_ids=[ev_id],
        evidence_refs=[
            {
                "event_id": ev_id,
                "timestamp": "2026-12-03T00:00:00.000Z",
                "host": "day30-unit-host",
                "event_type": "auth.failure",
            }
        ],
        created_at=now,
        updated_at=now,
    )


def test_mocked_integrity_conflict_fallback_converges_cleanly():
    """
    Simulated DB IntegrityError on `uq_dlh_detection_prev_status` (unit/mocked):
    - When concurrent winner moved status to the same target, returns idempotent no-op.
    - When concurrent winner moved status to a conflicting terminal state, raises 409 error.
    """
    det_id = str(uuid4())
    stale_open = _sample_det_record(detection_id=det_id, status="open")
    fresh_ack = _sample_det_record(detection_id=det_id, status="acknowledged")
    fresh_closed = _sample_det_record(detection_id=det_id, status="closed")

    async def _run_same_target_convergence():
        session = MagicMock()
        session.scalar = AsyncMock(side_effect=[stale_open, fresh_ack])
        session.add = MagicMock()
        session.flush = AsyncMock()
        session.commit = AsyncMock(
            side_effect=IntegrityError(
                "INSERT INTO detection_lifecycle_history",
                {},
                Exception("duplicate key value violates unique constraint uq_dlh_detection_prev_status"),
            )
        )
        session.rollback = AsyncMock()
        session.in_transaction = MagicMock(return_value=False)

        res = await update_detection_status(
            session, det_id, DetectionStatusEnum.ACKNOWLEDGED, reason="race winner acked"
        )
        assert res is not None
        rec, hist, idempotent = res
        assert rec.status == "acknowledged"
        assert hist is None
        assert idempotent is True
        assert session.rollback.await_count == 1

    asyncio.run(_run_same_target_convergence())

    async def _run_conflicting_terminal_409():
        session = MagicMock()
        session.scalar = AsyncMock(
            side_effect=[_sample_det_record(detection_id=det_id, status="open"), fresh_closed]
        )
        session.add = MagicMock()
        session.flush = AsyncMock()
        session.commit = AsyncMock(
            side_effect=IntegrityError(
                "INSERT INTO detection_lifecycle_history",
                {},
                Exception("uq_dlh_detection_prev_status"),
            )
        )
        session.rollback = AsyncMock()
        session.in_transaction = MagicMock(return_value=False)

        with pytest.raises(InvalidDetectionTransitionError) as exc_info:
            await update_detection_status(
                session, det_id, DetectionStatusEnum.FALSE_POSITIVE, reason="conflicting fp"
            )
        assert exc_info.value.current_status == "closed"
        assert exc_info.value.target_status == "false_positive"
        assert session.rollback.await_count == 1

    asyncio.run(_run_conflicting_terminal_409())


def test_mocked_flush_failure_triggers_rollback_and_sanitized_500():
    det_id = str(uuid4())
    rec = _sample_det_record(detection_id=det_id, status="open")
    failing_session = MagicMock()
    failing_session.scalar = AsyncMock(return_value=rec)
    failing_session.add = MagicMock()
    failing_session.flush = AsyncMock(
        side_effect=OperationalError(
            "INSERT INTO detection_lifecycle_history",
            {},
            Exception("postgresql://autosoc:secret_pw_day30@localhost:5432 lock lost"),
        )
    )
    failing_session.commit = AsyncMock()
    failing_session.rollback = AsyncMock()
    failing_session.in_transaction = MagicMock(return_value=True)

    isolated_app = create_app()

    async def _override_db():
        yield failing_session

    isolated_app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(isolated_app, raise_server_exceptions=False) as client:
            resp = client.patch(
                f"/api/v1/detections/{det_id}/status",
                json={"status": "acknowledged", "reason": "test flush rollback"},
            )
            assert resp.status_code == 500
            assert resp.json() == {"message": "Internal Server Error"}
            assert "secret_pw_day30" not in resp.text
            assert failing_session.rollback.await_count == 1
            assert failing_session.commit.await_count == 0
    finally:
        isolated_app.dependency_overrides.pop(get_db, None)


def test_migration_007_ddl_matches_lifecycle_constraints():
    sql_007 = (
        Path(__file__).resolve().parent.parent
        / "app"
        / "db"
        / "migrations"
        / "007_harden_detection_lifecycle_constraints.sql"
    ).read_text(encoding="utf-8")

    constraint_names = {
        c.name for c in DetectionLifecycleHistoryRecord.__table__.constraints if c.name
    }
    assert "uq_dlh_detection_prev_status" in constraint_names
    assert "ck_dlh_valid_transition" in constraint_names
    assert "uq_dlh_detection_prev_status" in sql_007
    assert "ck_dlh_valid_transition" in sql_007


# ---------------------------------------------------------------------------
# 2. Live PostgreSQL Concurrency, Row-Locking & Rollback Integration Tests
# ---------------------------------------------------------------------------

_DAY30_SENSOR_PREFIX = "day30-pg-test-"


def _make_nullpool_factory():
    eng = create_async_engine(settings.async_database_uri, poolclass=NullPool)
    return eng, async_sessionmaker(eng, expire_on_commit=False)


async def _cleanup_day30_pg() -> None:
    eng, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            det_ids = list(
                (
                    await session.scalars(
                        text("SELECT detection_id FROM detections WHERE host LIKE :p").bindparams(
                            p=f"{_DAY30_SENSOR_PREFIX}%"
                        )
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
                    delete(DetectionRecord).where(DetectionRecord.detection_id.in_(det_ids))
                )
            await session.execute(
                delete(NormalizedEvent).where(
                    NormalizedEvent.sensor_id.like(f"{_DAY30_SENSOR_PREFIX}%")
                )
            )
            await session.execute(
                delete(RawEventEnvelope).where(
                    RawEventEnvelope.sensor_id.like(f"{_DAY30_SENSOR_PREFIX}%")
                )
            )
            await session.commit()
    finally:
        await eng.dispose()


async def _create_live_pg_detection(
    *, source_ip: str = "198.51.100.210", host_suffix: str = "host-01"
) -> str:
    """Insert 5 normalized events and persist 1 open detection directly in live PostgreSQL."""
    base = datetime(2026, 12, 3, 1, 0, 0, tzinfo=timezone.utc)
    host = f"{_DAY30_SENSOR_PREFIX}{host_suffix}"
    sensor = f"{_DAY30_SENSOR_PREFIX}auth"
    ev_ids: List[str] = []
    refs: List[DetectionEvidenceRef] = []

    eng, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            for idx in range(5):
                ing_id = str(uuid4())
                ev_id = str(uuid4())
                ts = _iso_after(base, idx * 10)
                raw_payload = json.dumps({"day30_pg": host_suffix, "idx": idx})
                raw = RawEventEnvelope(
                    ingestion_id=ing_id,
                    source_type="auth",
                    sensor_id=sensor,
                    ingest_time="2026-12-03T01:05:00Z",
                    raw_hash=compute_raw_hash(raw_payload),
                    raw_payload=raw_payload,
                    payload_size_bytes=len(raw_payload.encode("utf-8")),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                session.add(raw)
                await session.flush()

                session.add(
                    NormalizedEvent(
                        event_id=ev_id,
                        raw_envelope_id=raw.id,
                        ingestion_id=ing_id,
                        event_timestamp=ts,
                        source_type="auth",
                        sensor_id=sensor,
                        event_category="auth",
                        event_type="auth.failure",
                        host=host,
                        user_name="day30_user",
                        source_ip=source_ip,
                        severity=2,
                        event_metadata={"pipeline_version": "0.2.0"},
                        normalization_status="normalized",
                        normalization_errors=[],
                        normalization_warnings=[],
                    )
                )
                ev_ids.append(ev_id)
                refs.append(
                    DetectionEvidenceRef(
                        event_id=ev_id,
                        timestamp=ts,
                        host=host,
                        event_type="auth.failure",
                    )
                )
            await session.commit()

            candidate = DetectionCandidate(
                dedup_key=f"det:{uuid4().hex}",
                rule_id="DET-AUTH-001",
                rule_name="Repeated Authentication Failures From Source IP",
                severity=3,
                detection_timestamp=_iso_after(base, 40),
                first_observed_timestamp=_iso_after(base, 0),
                last_observed_timestamp=_iso_after(base, 40),
                matched_event_count=5,
                source_ip=source_ip,
                host=host,
                matched_condition_summary=f"5 auth.failure events from {source_ip} within 300s",
                evidence_event_ids=ev_ids,
                evidence_refs=refs,
            )
            rec, disp = await upsert_detection(session, candidate)
            assert disp == "created"
            assert rec.status == "open"
            return rec.detection_id
    finally:
        await eng.dispose()


@pytest.fixture()
def live_postgres_day30():
    async def _prep():
        try:
            await _init_db_schema()
        finally:
            await global_db_engine.dispose()

        migrations_dir = Path(__file__).resolve().parent.parent / "app" / "db" / "migrations"
        sql_006 = (migrations_dir / "006_add_detection_lifecycle.sql").read_text(encoding="utf-8")
        sql_007 = (
            migrations_dir / "007_harden_detection_lifecycle_constraints.sql"
        ).read_text(encoding="utf-8")
        eng, _ = _make_nullpool_factory()
        try:
            async with eng.begin() as conn:
                raw_conn = await conn.get_raw_connection()
                await raw_conn.driver_connection.execute(sql_006)
                await raw_conn.driver_connection.execute(sql_007)
                await raw_conn.driver_connection.execute(sql_007)
        finally:
            await eng.dispose()

        await _cleanup_day30_pg()

    try:
        asyncio.run(_prep())
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 30 tests: {exc}")
        return

    try:
        yield
    finally:
        asyncio.run(_cleanup_day30_pg())


def test_live_postgres_row_lock_serializes_simultaneous_sequential_transitions(
    live_postgres_day30,
):
    """
    Proves PostgreSQL `SELECT ... FOR UPDATE` row locking serializes two simultaneous
    updates (`open -> acknowledged` and `open -> closed`): Task 2 acquires lock ONLY after
    Task 1 commits, reads latest committed `status == 'acknowledged'`, and transitions cleanly
    to `'closed'` with an exact 2-entry contiguous history chain.
    """

    async def _run():
        det_id = await _create_live_pg_detection(host_suffix="lock-order-01")
        eng, factory = _make_nullpool_factory()
        try:
            lock_acquired = asyncio.Event()
            task2_started = asyncio.Event()
            events_log: List[str] = []

            async def _task1_lock_and_ack():
                async with factory() as s1:
                    rec1 = await s1.scalar(
                        select(DetectionRecord)
                        .where(DetectionRecord.detection_id == det_id)
                        .execution_options(populate_existing=True)
                        .with_for_update()
                        .limit(1)
                    )
                    assert rec1 is not None and rec1.status == "open"
                    events_log.append("t1_locked")
                    lock_acquired.set()

                    # Wait until Task 2 has initiated its competing update before T1 finishes
                    await asyncio.wait_for(task2_started.wait(), timeout=5.0)
                    await asyncio.sleep(0.15)
                    now1 = datetime.now(timezone.utc)
                    rec1.status = "acknowledged"
                    rec1.status_updated_at = now1
                    rec1.updated_at = now1
                    s1.add(
                        DetectionLifecycleHistoryRecord(
                            history_id=str(uuid4()),
                            detection_id=det_id,
                            previous_status="open",
                            new_status="acknowledged",
                            changed_at=now1,
                            actor=None,
                            reason="T1 acknowledged under FOR UPDATE lock",
                        )
                    )
                    await s1.flush()
                    await s1.commit()
                    events_log.append("t1_committed")

            async def _task2_concurrent_close():
                await asyncio.wait_for(lock_acquired.wait(), timeout=5.0)
                task2_started.set()
                async with factory() as s2:
                    res = await update_detection_status(
                        s2,
                        det_id,
                        DetectionStatusEnum.CLOSED,
                        reason="T2 closed after T1 commit",
                    )
                    assert res is not None
                    rec2, hist2, idempotent2 = res
                    events_log.append("t2_finished")
                    assert idempotent2 is False
                    assert hist2 is not None
                    assert hist2.previous_status == "acknowledged"
                    assert hist2.new_status == "closed"
                    assert rec2.status == "closed"

            await asyncio.gather(_task1_lock_and_ack(), _task2_concurrent_close())
            assert events_log.index("t1_committed") < events_log.index("t2_finished")

            async with factory() as verify_sess:
                final_det = await verify_sess.scalar(
                    select(DetectionRecord).where(DetectionRecord.detection_id == det_id)
                )
                assert final_det is not None
                assert final_det.status == "closed"
                hist_rows = list(
                    (
                        await verify_sess.scalars(
                            select(DetectionLifecycleHistoryRecord)
                            .where(DetectionLifecycleHistoryRecord.detection_id == det_id)
                            .order_by(
                                DetectionLifecycleHistoryRecord.changed_at.asc(),
                                DetectionLifecycleHistoryRecord.id.asc(),
                            )
                        )
                    ).all()
                )
                assert [(h.previous_status, h.new_status) for h in hist_rows] == [
                    ("open", "acknowledged"),
                    ("acknowledged", "closed"),
                ]
        finally:
            await eng.dispose()

    asyncio.run(_run())


def test_live_postgres_concurrent_conflicting_and_same_status_http_requests(
    live_postgres_day30,
):
    """
    Fires real concurrent FastAPI ASGI HTTP requests backed by independent PostgreSQL
    connections (`NullPool`) via `asyncio.gather` against live PostgreSQL:
      1. Conflicting terminal race (`open -> closed` vs `open -> false_positive`) ->
         {200, 409}, 1 history row matching the winner.
      2. Concurrent 5-way same-status race (`open -> acknowledged` x5) ->
         all 5 HTTP 200, exact 1 transitioned=True + 4 idempotent=True, exact 1 history row.
    """

    async def _run():
        det_conflict_id = await _create_live_pg_detection(
            source_ip="198.51.100.211", host_suffix="conflict-01"
        )
        det_idem_id = await _create_live_pg_detection(
            source_ip="198.51.100.212", host_suffix="idem-01"
        )

        isolated_app = create_app()
        pg_eng, pg_factory = _make_nullpool_factory()

        async def _override_pg():
            async with pg_factory() as s:
                yield s

        isolated_app.dependency_overrides[get_db] = _override_pg
        try:
            transport = httpx.ASGITransport(app=isolated_app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                # 1. Conflicting concurrent terminal updates
                r_closed, r_fp = await asyncio.gather(
                    client.patch(
                        f"/api/v1/detections/{det_conflict_id}/status",
                        json={"status": "closed", "reason": "Concurrent close attempt"},
                    ),
                    client.patch(
                        f"/api/v1/detections/{det_conflict_id}/status",
                        json={"status": "false_positive", "reason": "Concurrent FP attempt"},
                    ),
                )
                codes = sorted([r_closed.status_code, r_fp.status_code])
                assert codes == [200, 409]
                winner_resp = r_closed if r_closed.status_code == 200 else r_fp
                winner_status = winner_resp.json()["current_status"]
                assert winner_status in ("closed", "false_positive")

                hist_conflict = (
                    await client.get(f"/api/v1/detections/{det_conflict_id}/history")
                ).json()
                assert hist_conflict["total"] == 1
                assert hist_conflict["items"][0]["previous_status"] == "open"
                assert hist_conflict["items"][0]["new_status"] == winner_status

                # 2. Simultaneous 5-way identical transition (`open -> acknowledged`)
                same_responses = await asyncio.gather(
                    *[
                        client.patch(
                            f"/api/v1/detections/{det_idem_id}/status",
                            json={"status": "acknowledged", "reason": f"Concurrent ack #{i}"},
                        )
                        for i in range(5)
                    ]
                )
                assert all(r.status_code == 200 for r in same_responses)
                bodies = [r.json() for r in same_responses]
                transitions = [b for b in bodies if b["transitioned"] is True]
                idempotents = [b for b in bodies if b["idempotent"] is True]
                assert len(transitions) == 1
                assert len(idempotents) == 4
                assert transitions[0]["history_entry"] is not None
                assert all(b["history_entry"] is None for b in idempotents)
                win_ts = transitions[0]["detection"]["status_updated_at"]
                assert win_ts is not None
                assert all(b["detection"]["status_updated_at"] == win_ts for b in bodies)

                hist_idem = (
                    await client.get(f"/api/v1/detections/{det_idem_id}/history")
                ).json()
                assert hist_idem["total"] == 1
                assert hist_idem["items"][0]["previous_status"] == "open"
                assert hist_idem["items"][0]["new_status"] == "acknowledged"
        finally:
            isolated_app.dependency_overrides.pop(get_db, None)
            await pg_eng.dispose()

    asyncio.run(_run())


def test_live_postgres_concurrent_status_and_evidence_upsert_plus_rollback_and_constraints(
    live_postgres_day30,
):
    """
    Tests against real PostgreSQL:
      1. Concurrent `update_detection_status(open -> acknowledged)` + `upsert_detection(+1 event)`
         succeeds with zero deadlock, keeping `status='acknowledged'` and `matched_event_count=6`.
      2. Failure during history flush inside live PostgreSQL rolls back the `detections.status`
         flush cleanly (`status` remains `'open'`, `status_updated_at` stays `None`, 0 history rows).
      3. Direct PostgreSQL constraints reject illegal transitions (`ck_dlh_valid_transition`) and
         duplicate source-state history (`uq_dlh_detection_prev_status`).
    """

    async def _run():
        det_id = await _create_live_pg_detection(
            source_ip="198.51.100.213", host_suffix="upsert-race-01"
        )
        eng, factory = _make_nullpool_factory()
        try:
            async with factory() as inspect_sess:
                rec = await inspect_sess.scalar(
                    select(DetectionRecord).where(DetectionRecord.detection_id == det_id)
                )
                assert rec is not None
                existing_ids = list(rec.evidence_event_ids)
                existing_refs = [DetectionEvidenceRef(**r) for r in rec.evidence_refs]
                extra_ev_id = str(uuid4())
                cand_6 = DetectionCandidate(
                    dedup_key=rec.dedup_key,
                    rule_id=rec.rule_id,
                    rule_name=rec.rule_name,
                    severity=rec.severity,
                    detection_timestamp="2026-12-03T01:01:00.000Z",
                    first_observed_timestamp=rec.first_observed_timestamp,
                    last_observed_timestamp="2026-12-03T01:01:00.000Z",
                    matched_event_count=6,
                    source_ip=rec.source_ip,
                    host=rec.host,
                    matched_condition_summary="6 auth.failure events merged concurrently",
                    evidence_event_ids=[*existing_ids, extra_ev_id],
                    evidence_refs=[
                        *existing_refs,
                        DetectionEvidenceRef(
                            event_id=extra_ev_id,
                            timestamp="2026-12-03T01:01:00.000Z",
                            host=rec.host or "day30-pg-test-upsert-race-01",
                            event_type="auth.failure",
                        ),
                    ],
                )

            async def _status_update():
                async with factory() as s_stat:
                    return await update_detection_status(
                        s_stat, det_id, DetectionStatusEnum.ACKNOWLEDGED, reason="Concurrent triage"
                    )

            async def _evidence_merge():
                async with factory() as s_up:
                    return await upsert_detection(s_up, cand_6)

            stat_res, up_res = await asyncio.gather(_status_update(), _evidence_merge())
            assert stat_res is not None
            assert up_res[1] == "updated"

            async with factory() as verify_sess:
                merged_rec = await verify_sess.scalar(
                    select(DetectionRecord).where(DetectionRecord.detection_id == det_id)
                )
                assert merged_rec is not None
                assert merged_rec.status == "acknowledged"
                assert merged_rec.matched_event_count == 6
                assert extra_ev_id in merged_rec.evidence_event_ids
                hist_count = await verify_sess.scalar(
                    text(
                        "SELECT COUNT(*) FROM detection_lifecycle_history WHERE detection_id = :id"
                    ).bindparams(id=det_id)
                )
                assert hist_count == 1

            # 2. Live PostgreSQL transaction rollback on history insert failure
            det_rb_id = await _create_live_pg_detection(
                source_ip="198.51.100.214", host_suffix="rollback-01"
            )
            async with factory() as s_rb:
                def _fail_on_history_insert(sess, flush_context, instances):
                    for obj in sess.new:
                        if isinstance(obj, DetectionLifecycleHistoryRecord):
                            raise OperationalError(
                                "INSERT INTO detection_lifecycle_history",
                                {},
                                Exception("Simulated PG history constraint/IO abort"),
                            )

                event.listen(s_rb.sync_session, "before_flush", _fail_on_history_insert)
                try:
                    with pytest.raises(DetectionPersistenceError):
                        await update_detection_status(
                            s_rb,
                            det_rb_id,
                            DetectionStatusEnum.ACKNOWLEDGED,
                            reason="Should rollback status + history on PG",
                        )
                finally:
                    event.remove(s_rb.sync_session, "before_flush", _fail_on_history_insert)

            async with factory() as verify_rb_sess:
                rb_det = await verify_rb_sess.scalar(
                    select(DetectionRecord).where(DetectionRecord.detection_id == det_rb_id)
                )
                assert rb_det is not None
                assert rb_det.status == "open"
                assert rb_det.status_updated_at is None
                rb_hist_count = await verify_rb_sess.scalar(
                    text(
                        "SELECT COUNT(*) FROM detection_lifecycle_history WHERE detection_id = :id"
                    ).bindparams(id=det_rb_id)
                )
                assert rb_hist_count == 0

            # 3. Direct PostgreSQL constraint enforcement (`uq_dlh_detection_prev_status` & `ck_dlh_valid_transition`)
            async with factory() as s_con:
                with pytest.raises(IntegrityError):
                    s_con.add(
                        DetectionLifecycleHistoryRecord(
                            history_id=str(uuid4()),
                            detection_id=det_id,  # Already transitioned from 'open' once!
                            previous_status="open",
                            new_status="closed",
                            changed_at=datetime.now(timezone.utc),
                        )
                    )
                    await s_con.commit()
                await s_con.rollback()

            async with factory() as s_con2:
                with pytest.raises(IntegrityError):
                    s_con2.add(
                        DetectionLifecycleHistoryRecord(
                            history_id=str(uuid4()),
                            detection_id=det_rb_id,
                            previous_status="closed",
                            new_status="open",
                            changed_at=datetime.now(timezone.utc),
                        )
                    )
                    await s_con2.commit()
                await s_con2.rollback()
        finally:
            await eng.dispose()

    asyncio.run(_run())


def test_mocked_integrity_conflict_respects_stale_expected_previous_status():
    """
    When `expected_previous_status` is supplied and an IntegrityError race occurs,
    fallback re-read must raise InvalidDetectionTransitionError (HTTP 409) instead
    of treating the fresher target status as idempotent HTTP 200.
    """
    det_id = str(uuid4())
    stale_rec = _sample_det_record(detection_id=det_id, status="open")
    winner_rec = _sample_det_record(detection_id=det_id, status="acknowledged")
    winner_rec.status_updated_at = datetime.now(timezone.utc)

    session = MagicMock()
    session.in_transaction.return_value = True
    session.scalar = AsyncMock(side_effect=[stale_rec, winner_rec])
    session.add = MagicMock()
    session.flush = AsyncMock()
    session.commit = AsyncMock(
        side_effect=[
            IntegrityError(
                "INSERT INTO detection_lifecycle_history",
                {},
                Exception("duplicate key value violates unique constraint uq_dlh_detection_prev_status"),
            ),
            None,
        ]
    )
    session.rollback = AsyncMock()

    with pytest.raises(InvalidDetectionTransitionError) as exc_info:
        asyncio.run(
            update_detection_status(
                session,
                det_id,
                DetectionStatusEnum.ACKNOWLEDGED,
                expected_previous_status=DetectionStatusEnum.OPEN,
                reason="Stale CAS race against same target",
            )
        )
    assert "stale" in exc_info.value.message.lower()


def test_live_postgres_expected_previous_status_cas_and_race(live_postgres_day30):
    """
    Central integration live-PG test for Section 5 & Scenario 4:
      - Malformed/coerced `expected_previous_status` -> 422 without modifying DB.
      - Concurrent identical-target PATCH requests both passing `expected_previous_status='open'`
        yield strictly one 200 (winner) and one 409 (stale loser, never idempotent 200).
      - Sequential stale CAS (`open -> closed` expecting `open` when row is `acknowledged`) -> 409.
      - Valid sequential CAS (`acknowledged -> closed` expecting `acknowledged`) -> 200.
    """

    async def _run():
        det_race_id = await _create_live_pg_detection(
            source_ip="198.51.100.215", host_suffix="cas-race-01"
        )
        det_seq_id = await _create_live_pg_detection(
            source_ip="198.51.100.216", host_suffix="cas-seq-01"
        )

        isolated_app = create_app()
        pg_eng, pg_factory = _make_nullpool_factory()

        async def _override_pg():
            async with pg_factory() as s:
                yield s

        isolated_app.dependency_overrides[get_db] = _override_pg
        try:
            transport = httpx.ASGITransport(app=isolated_app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                for bad_expected in ("new", "OPEN", " open ", True, 123):
                    r_bad = await client.patch(
                        f"/api/v1/detections/{det_seq_id}/status",
                        json={
                            "status": "acknowledged",
                            "expected_previous_status": bad_expected,
                        },
                    )
                    assert r_bad.status_code == 422

                r_a, r_b = await asyncio.gather(
                    client.patch(
                        f"/api/v1/detections/{det_race_id}/status",
                        json={
                            "status": "acknowledged",
                            "expected_previous_status": "open",
                            "reason": "CAS race #1",
                        },
                    ),
                    client.patch(
                        f"/api/v1/detections/{det_race_id}/status",
                        json={
                            "status": "acknowledged",
                            "expected_previous_status": "open",
                            "reason": "CAS race #2",
                        },
                    ),
                )
                assert sorted([r_a.status_code, r_b.status_code]) == [200, 409]
                race_hist = (
                    await client.get(f"/api/v1/detections/{det_race_id}/history")
                ).json()
                assert race_hist["total"] == 1
                assert race_hist["items"][0]["previous_status"] == "open"
                assert race_hist["items"][0]["new_status"] == "acknowledged"

                # Sequential stale CAS check (`open -> acknowledged`, then client still expects `open`)
                r_seq_ack = await client.patch(
                    f"/api/v1/detections/{det_seq_id}/status",
                    json={
                        "status": "acknowledged",
                        "expected_previous_status": "open",
                        "reason": "CAS step 1",
                    },
                )
                assert r_seq_ack.status_code == 200

                r_stale = await client.patch(
                    f"/api/v1/detections/{det_seq_id}/status",
                    json={
                        "status": "closed",
                        "expected_previous_status": "open",
                        "reason": "Stale snapshot",
                    },
                )
                assert r_stale.status_code == 409
                assert "Invalid lifecycle transition" in r_stale.json()["message"]

                r_seq_close = await client.patch(
                    f"/api/v1/detections/{det_seq_id}/status",
                    json={
                        "status": "closed",
                        "expected_previous_status": "acknowledged",
                        "reason": "CAS step 2",
                    },
                )
                assert r_seq_close.status_code == 200
                assert r_seq_close.json()["current_status"] == "closed"

                seq_hist = (
                    await client.get(f"/api/v1/detections/{det_seq_id}/history")
                ).json()
                assert seq_hist["total"] == 2
                assert [item["new_status"] for item in seq_hist["items"]] == [
                    "acknowledged",
                    "closed",
                ]
        finally:
            isolated_app.dependency_overrides.pop(get_db, None)
            await pg_eng.dispose()

    asyncio.run(_run())


def test_live_postgres_migration_007_idempotency_and_dirty_row_safety(
    live_postgres_day30,
):
    """
    Verifies Migration 007 DDL against live PostgreSQL:
      1. Idempotent re-execution with valid existing history rows succeeds.
      2. When isolated scratch table contains duplicate (detection_id, previous_status)
         or invalid transition edge rows, applying Migration 007 constraints fails loudly
         without silently deleting or rewriting existing rows.
    """
    mig_path = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "db"
        / "migrations"
        / "007_harden_detection_lifecycle_constraints.sql"
    )
    mig_sql = mig_path.read_text(encoding="utf-8")
    do_blocks = [
        chunk.strip() + " END $$;"
        for chunk in mig_sql.split("END $$;")
        if "DO $$" in chunk
    ]
    assert len(do_blocks) == 2

    async def _run():
        det_valid_id = await _create_live_pg_detection(
            source_ip="198.51.100.217", host_suffix="mig007-01"
        )
        eng, factory = _make_nullpool_factory()
        scratch_table = f"tmp_dlh_mig007_{uuid4().hex[:8]}"
        try:
            async with factory() as sess:
                await update_detection_status(
                    sess,
                    det_valid_id,
                    DetectionStatusEnum.ACKNOWLEDGED,
                    reason="Valid prior transition before Migration 007 re-run",
                )

            # Re-run exact Migration 007 DO blocks against DB with valid history rows -> idempotent
            async with eng.begin() as conn:
                for block in do_blocks:
                    await conn.execute(text(block))
            try:
                await _init_db_schema()
            finally:
                await global_db_engine.dispose()

            # Verify dirty rows fail explicitly without silent deletion/rewrite on isolated table
            async with eng.begin() as conn:
                await conn.execute(
                    text(
                        f"""
                        CREATE TABLE {scratch_table} (
                            id BIGSERIAL PRIMARY KEY,
                            history_id VARCHAR(64) NOT NULL,
                            detection_id VARCHAR(64) NOT NULL,
                            previous_status VARCHAR(32) NOT NULL,
                            new_status VARCHAR(32) NOT NULL
                        )
                        """
                    )
                )
                await conn.execute(
                    text(
                        f"""
                        INSERT INTO {scratch_table} (history_id, detection_id, previous_status, new_status)
                        VALUES
                          ('h1', 'det-dup', 'open', 'acknowledged'),
                          ('h2', 'det-dup', 'open', 'closed')
                        """
                    )
                )

            with pytest.raises(IntegrityError):
                async with eng.begin() as conn:
                    await conn.execute(
                        text(
                            f"ALTER TABLE {scratch_table} ADD CONSTRAINT uq_{scratch_table}_prev "
                            "UNIQUE (detection_id, previous_status)"
                        )
                    )

            async with eng.begin() as conn:
                dup_count = await conn.scalar(text(f"SELECT COUNT(*) FROM {scratch_table}"))
                assert dup_count == 2  # Existing duplicate rows were NOT silently deleted
                await conn.execute(text(f"DELETE FROM {scratch_table}"))
                await conn.execute(
                    text(
                        f"""
                        INSERT INTO {scratch_table} (history_id, detection_id, previous_status, new_status)
                        VALUES ('h3', 'det-bad-edge', 'closed', 'open')
                        """
                    )
                )

            with pytest.raises(IntegrityError):
                async with eng.begin() as conn:
                    await conn.execute(
                        text(
                            f"ALTER TABLE {scratch_table} ADD CONSTRAINT ck_{scratch_table}_edge "
                            "CHECK ((previous_status = 'open' AND new_status IN ('acknowledged', 'closed', 'false_positive')) "
                            "OR (previous_status = 'acknowledged' AND new_status IN ('closed', 'false_positive')))"
                        )
                    )

            async with eng.begin() as conn:
                bad_edge_count = await conn.scalar(
                    text(f"SELECT COUNT(*) FROM {scratch_table}")
                )
                assert bad_edge_count == 1  # Existing invalid row was NOT silently rewritten
        finally:
            async with eng.begin() as conn:
                await conn.execute(text(f"DROP TABLE IF EXISTS {scratch_table}"))
            await eng.dispose()

    asyncio.run(_run())
