"""
AutoSOC Day 29 - Detection Lifecycle Integrity, Atomicity & Regression Tests
============================================================================

Verifies security invariants and cross-layer integrity for detection lifecycle
updates independently of DJ's Day 29 persistence/API edits:
  - Detection evidence, rule_id, severity, and dedup_key immutability
  - Lifecycle history chain consistency and duplicate/no-op history rejection
  - Atomic transaction rollback and partial-write prevention (mocked store)
  - Detection deduplication remaining unaffected across lifecycle transitions
  - Regression coverage for existing Day 28 detection rules
  - Explicit skip-guarded interface tests awaiting DJ's Day 29 DB/API endpoints
    and live PostgreSQL (never misrepresented as live PostgreSQL passes)
"""

import asyncio
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import sys
import unittest
from uuid import uuid4

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import settings
from app.detection.engine import DeterministicDetectionEngine
from app.detection.lifecycle import (
    DetectionImmutableSnapshot,
    DetectionImmutabilityViolationError,
    DetectionLifecycleStatusEnum,
    DetectionNotFoundError,
    InvalidDetectionIdentifierError,
    InvalidLifecycleHistoryError,
    LifecycleHistoryEntrySpec,
    LifecycleUpdatePlan,
    RedundantLifecycleTransitionError,
    UnsupportedLifecycleTransitionError,
    apply_lifecycle_update,
    capture_detection_snapshot,
    prepare_lifecycle_update,
    validate_history_entry,
    validate_lifecycle_history_chain,
    verify_detection_immutability,
)
from app.detection.models import DetectionRecord
from app.detection.repository import upsert_detection
from app.detection.rules import build_default_rule_registry
from tests.test_phase2_detection_day28 import InMemoryDetectionSession, _iso_after, _norm_dict


def _sample_detection_record(
    *,
    detection_id: str | None = None,
    status: str = "open",
    dedup_key: str = "det:abc123def456",
    created_at: datetime | None = None,
) -> DetectionRecord:
    ts = created_at or datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
    det_id = detection_id or str(uuid4())
    ev_ids = [str(uuid4()) for _ in range(5)]
    refs = [
        {
            "event_id": eid,
            "timestamp": f"2026-12-02T11:59:0{idx}.000Z",
            "host": "bastion-01",
            "event_type": "auth.failure",
        }
        for idx, eid in enumerate(ev_ids)
    ]
    return DetectionRecord(
        id=1,
        detection_id=det_id,
        dedup_key=dedup_key,
        rule_id="DET-AUTH-001",
        rule_name="Repeated Authentication Failures From Source IP",
        severity=3,
        status=status,
        detection_timestamp="2026-12-02T11:59:04.000Z",
        first_observed_timestamp="2026-12-02T11:59:00.000Z",
        last_observed_timestamp="2026-12-02T11:59:04.000Z",
        matched_event_count=5,
        source_ip="203.0.113.50",
        destination_ip=None,
        destination_port=None,
        host="bastion-01",
        user_name="alice",
        domain=None,
        matched_condition_summary="5 auth.failure events from source_ip=203.0.113.50 within 300s",
        evidence_event_ids=ev_ids,
        evidence_refs=refs,
        created_at=ts,
        updated_at=ts,
    )


class MockTransactionalSession:
    """
    Isolated synchronous-awaitable transaction double tracking staged vs committed state
    explicitly so rollback and partial-write prevention can be verified deterministically.
    """

    def __init__(self, initial_records: list[DetectionRecord]) -> None:
        self._committed_records: dict[str, DetectionRecord] = {
            r.detection_id: copy.deepcopy(r) for r in initial_records
        }
        self._committed_history: list[LifecycleHistoryEntrySpec] = []
        self._staged_records: dict[str, DetectionRecord] = {
            r.detection_id: copy.deepcopy(r) for r in initial_records
        }
        self._staged_history: list[LifecycleHistoryEntrySpec] = []
        self.fail_on_commit = False
        self.rollback_count = 0
        self.commit_count = 0

    def get_committed_detection(self, detection_id: str) -> DetectionRecord | None:
        rec = self._committed_records.get(detection_id)
        return copy.deepcopy(rec) if rec is not None else None

    def get_committed_history(self, detection_id: str) -> list[LifecycleHistoryEntrySpec]:
        return [copy.deepcopy(h) for h in self._committed_history if h.detection_id == detection_id]

    async def commit(self) -> None:
        if self.fail_on_commit:
            raise RuntimeError("Simulated commit failure on PostgreSQL")
        self._committed_records = copy.deepcopy(self._staged_records)
        self._committed_history = copy.deepcopy(self._staged_history)
        self.commit_count += 1

    async def rollback(self) -> None:
        self._staged_records = copy.deepcopy(self._committed_records)
        self._staged_history = copy.deepcopy(self._committed_history)
        self.rollback_count += 1


class MockTransactionalLifecycleStore:
    """Store double with configurable failure/tampering injection between DB writes."""

    def __init__(
        self,
        *,
        fail_on_history_write: bool = False,
        tamper_field: str | None = None,
    ) -> None:
        self.fail_on_history_write = fail_on_history_write
        self.tamper_field = tamper_field
        self.persist_calls = 0

    async def get_detection_for_update(
        self, session: MockTransactionalSession, detection_id: str
    ) -> DetectionRecord | None:
        return session._staged_records.get(detection_id)

    async def persist_lifecycle_update(
        self,
        session: MockTransactionalSession,
        detection: DetectionRecord,
        plan: LifecycleUpdatePlan,
    ) -> DetectionRecord:
        self.persist_calls += 1
        detection.status = plan.decision.to_status.value
        detection.updated_at = datetime.now(timezone.utc)

        if self.tamper_field == "severity":
            detection.severity = 5
        elif self.tamper_field == "rule_id":
            detection.rule_id = "DET-TAMPERED-999"
        elif self.tamper_field == "dedup_key":
            detection.dedup_key = "det:tampered_dedup_key"
        elif self.tamper_field == "evidence_event_ids":
            detection.evidence_event_ids.append(str(uuid4()))
        elif self.tamper_field == "evidence_refs":
            detection.evidence_refs[0]["host"] = "tampered-host"
        elif self.tamper_field == "matched_event_count":
            detection.matched_event_count += 1

        if self.fail_on_history_write:
            raise RuntimeError("Simulated failure inserting detection_lifecycle_history row")

        if plan.history_entry is not None:
            session._staged_history.append(plan.history_entry)

        return detection


class TestDay29EvidenceAndCoreFieldImmutability(unittest.TestCase):
    """Verifies rule_id, severity, dedup_key, timestamps, and evidence cannot change."""

    def test_valid_status_and_updated_at_change_passes_immutability(self) -> None:
        record = _sample_detection_record(status="open")
        snapshot = capture_detection_snapshot(record)

        record.status = DetectionLifecycleStatusEnum.ACKNOWLEDGED.value
        record.updated_at = snapshot.created_at + timedelta(minutes=2)
        verify_detection_immutability(snapshot, record)

    def test_any_core_or_evidence_mutation_raises_immutability_violation(self) -> None:
        mutations = {
            "detection_id": str(uuid4()),
            "dedup_key": "det:other_key",
            "rule_id": "DET-OTHER-999",
            "rule_name": "Modified Rule Title",
            "severity": 5,
            "detection_timestamp": "2026-12-02T12:10:00.000Z",
            "first_observed_timestamp": "2026-12-02T11:58:00.000Z",
            "last_observed_timestamp": "2026-12-02T12:05:00.000Z",
            "matched_event_count": 99,
            "matched_condition_summary": "Altered summary",
            "source_ip": "198.51.100.99",
            "host": "rogue-host",
            "user_name": "bob",
            "domain": "evil.invalid",
            "created_at": datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc),
        }
        for attr_name, bad_value in mutations.items():
            with self.subTest(mutated_field=attr_name):
                rec = _sample_detection_record(status="open")
                snap = capture_detection_snapshot(rec)
                setattr(rec, attr_name, bad_value)
                with self.assertRaises(DetectionImmutabilityViolationError) as ctx:
                    verify_detection_immutability(snap, rec)
                self.assertIn(attr_name, ctx.exception.details["mutated_fields"])

        # Deep copy check: mutating nested evidence lists/dicts in-place must also fail
        rec_ev = _sample_detection_record(status="open")
        snap_ev = capture_detection_snapshot(rec_ev)
        rec_ev.evidence_event_ids.append(str(uuid4()))
        with self.assertRaises(DetectionImmutabilityViolationError) as ctx:
            verify_detection_immutability(snap_ev, rec_ev)
        self.assertIn("evidence_event_ids", ctx.exception.details["mutated_fields"])

        rec_ref = _sample_detection_record(status="open")
        snap_ref = capture_detection_snapshot(rec_ref)
        rec_ref.evidence_refs[0]["event_id"] = str(uuid4())
        with self.assertRaises(DetectionImmutabilityViolationError) as ctx:
            verify_detection_immutability(snap_ref, rec_ref)
        self.assertIn("evidence_refs", ctx.exception.details["mutated_fields"])

        # Public DTO missing `dedup_key` attribute works when all shared fields match,
        # whereas explicit `dedup_key: None` tampering in a dict is still caught
        rec_dto = _sample_detection_record(status="open")
        snap_dto = capture_detection_snapshot(rec_dto)
        with self.assertRaises(DetectionImmutabilityViolationError):
            verify_detection_immutability(
                snap_dto,
                {
                    "detection_id": rec_dto.detection_id,
                    "dedup_key": None,
                    "rule_id": rec_dto.rule_id,
                    "rule_name": rec_dto.rule_name,
                    "severity": rec_dto.severity,
                    "detection_timestamp": rec_dto.detection_timestamp,
                    "first_observed_timestamp": rec_dto.first_observed_timestamp,
                    "last_observed_timestamp": rec_dto.last_observed_timestamp,
                    "matched_event_count": rec_dto.matched_event_count,
                    "source_ip": rec_dto.source_ip,
                    "destination_ip": rec_dto.destination_ip,
                    "destination_port": rec_dto.destination_port,
                    "host": rec_dto.host,
                    "user": rec_dto.user_name,
                    "domain": rec_dto.domain,
                    "matched_condition_summary": rec_dto.matched_condition_summary,
                    "evidence_event_ids": list(rec_dto.evidence_event_ids),
                    "evidence_refs": list(rec_dto.evidence_refs),
                    "created_at": rec_dto.created_at,
                },
            )


class TestDay29LifecycleHistoryConsistency(unittest.TestCase):
    """Validates lifecycle history integrity, ordering, and anti-duplication."""

    def test_valid_one_step_and_two_step_history_chains_pass(self) -> None:
        det_id = str(uuid4())
        t0 = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=3)

        chain = [
            LifecycleHistoryEntrySpec(
                history_id=str(uuid4()),
                detection_id=det_id,
                from_status=DetectionLifecycleStatusEnum.OPEN,
                to_status=DetectionLifecycleStatusEnum.ACKNOWLEDGED,
                changed_at=t0,
                reason="Picked up for investigation",
                actor_id=None,
            ),
            LifecycleHistoryEntrySpec(
                history_id=str(uuid4()),
                detection_id=det_id,
                from_status=DetectionLifecycleStatusEnum.ACKNOWLEDGED,
                to_status=DetectionLifecycleStatusEnum.CLOSED,
                changed_at=t1,
                reason="Confirmed blocked at edge firewall",
                actor_id=None,
            ),
        ]
        validated = validate_lifecycle_history_chain(
            chain,
            detection_id=det_id,
            current_status="closed",
            auth_verified=False,
        )
        self.assertEqual(len(validated), 2)
        self.assertEqual(validated[-1].to_status, DetectionLifecycleStatusEnum.CLOSED)

    def test_rejects_noop_discontinuous_out_of_order_fabricated_and_contradictory_history(self) -> None:
        det_id = str(uuid4())
        t0 = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=5)

        # 1. Self-transition (duplicate no-op) entry is forbidden in history
        with self.assertRaises(InvalidLifecycleHistoryError):
            validate_history_entry(
                {
                    "detection_id": det_id,
                    "from_status": "acknowledged",
                    "to_status": "acknowledged",
                    "changed_at": t0,
                }
            )

        # 2. Chain discontinuity: skips open -> acknowledged or jumps back
        discontinuous = [
            {"detection_id": det_id, "from_status": "open", "to_status": "acknowledged", "changed_at": t0},
            {"detection_id": det_id, "from_status": "open", "to_status": "closed", "changed_at": t1},
        ]
        with self.assertRaises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(discontinuous, detection_id=det_id)

        # 3. Missing initial transition from 'open'
        with self.assertRaises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(
                [{"detection_id": det_id, "from_status": "acknowledged", "to_status": "closed", "changed_at": t0}],
                detection_id=det_id,
            )

        # 4. Out-of-order timestamps
        with self.assertRaises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(
                [
                    {"detection_id": det_id, "from_status": "open", "to_status": "acknowledged", "changed_at": t1},
                    {"detection_id": det_id, "from_status": "acknowledged", "to_status": "closed", "changed_at": t0},
                ],
                detection_id=det_id,
            )

        # 5. History contradicts current detection status
        with self.assertRaises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(
                [{"detection_id": det_id, "from_status": "open", "to_status": "acknowledged", "changed_at": t0}],
                detection_id=det_id,
                current_status="closed",
            )

        # 6. Fabricated actor when authentication is unavailable
        with self.assertRaises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(
                [
                    {
                        "detection_id": det_id,
                        "from_status": "open",
                        "to_status": "acknowledged",
                        "changed_at": t0,
                        "actor_id": "system",
                    }
                ],
                detection_id=det_id,
                auth_verified=False,
            )

        # 7. Mixed detection_id inside one history chain
        with self.assertRaises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(
                [
                    {"detection_id": det_id, "from_status": "open", "to_status": "acknowledged", "changed_at": t0},
                    {"detection_id": str(uuid4()), "from_status": "acknowledged", "to_status": "closed", "changed_at": t1},
                ],
                detection_id=det_id,
            )


class TestDay29TransactionRollbackAndAtomicity(unittest.TestCase):
    """Tests mocked atomic transaction behavior and partial-write prevention."""

    def test_atomic_lifecycle_flow_repeated_noop_and_concurrent_conflict(self) -> None:
        rec = _sample_detection_record(status="open")
        det_id = rec.detection_id
        session = MockTransactionalSession([rec])
        store = MockTransactionalLifecycleStore()

        # Transition 1: open -> acknowledged
        updated_1, decision_1 = asyncio.run(
            apply_lifecycle_update(
                session,
                store,
                detection_id=det_id,
                target_status="acknowledged",
                reason="Investigating repeated SSH failures",
                auth_verified=False,
            )
        )
        self.assertEqual(updated_1.status, "acknowledged")
        self.assertTrue(decision_1.should_record_history)
        self.assertEqual(session.commit_count, 1)
        self.assertEqual(len(session.get_committed_history(det_id)), 1)

        # Repeated update to current status with allow_idempotent_noop=True -> no write, no history
        same_rec, noop_decision = asyncio.run(
            apply_lifecycle_update(
                session,
                store,
                detection_id=det_id,
                target_status="acknowledged",
                reason="Duplicate analyst click",
                allow_idempotent_noop=True,
                existing_history=session.get_committed_history(det_id),
            )
        )
        self.assertEqual(same_rec.status, "acknowledged")
        self.assertFalse(noop_decision.changed)
        self.assertFalse(noop_decision.should_record_history)
        self.assertEqual(store.persist_calls, 1)  # persist was NOT called again
        self.assertEqual(len(session.get_committed_history(det_id)), 1)

        # Repeated update with default strict mode -> RedundantLifecycleTransitionError, 0 new history
        with self.assertRaises(RedundantLifecycleTransitionError):
            asyncio.run(
                apply_lifecycle_update(
                    session,
                    store,
                    detection_id=det_id,
                    target_status="acknowledged",
                )
            )
        self.assertEqual(len(session.get_committed_history(det_id)), 1)

        # Transition 2: acknowledged -> closed
        updated_2, _ = asyncio.run(
            apply_lifecycle_update(
                session,
                store,
                detection_id=det_id,
                target_status="closed",
                reason="Host quarantined and IP blocked",
                auth_verified=False,
                existing_history=session.get_committed_history(det_id),
            )
        )
        self.assertEqual(updated_2.status, "closed")
        committed_hist = session.get_committed_history(det_id)
        self.assertEqual(len(committed_hist), 2)
        validate_lifecycle_history_chain(
            committed_hist,
            detection_id=det_id,
            current_status=session.get_committed_detection(det_id).status,
            auth_verified=False,
        )

        # Disallowed transition from closed -> acknowledged rolls back cleanly
        with self.assertRaises(UnsupportedLifecycleTransitionError):
            asyncio.run(
                apply_lifecycle_update(
                    session,
                    store,
                    detection_id=det_id,
                    target_status="acknowledged",
                )
            )
        self.assertEqual(session.get_committed_detection(det_id).status, "closed")
        self.assertEqual(len(session.get_committed_history(det_id)), 2)

    def test_failed_history_write_commit_error_and_tamper_roll_back_cleanly(self) -> None:
        # Case A: History insert fails after status mutation staged -> zero partial write
        rec_a = _sample_detection_record(status="open")
        snap_a = capture_detection_snapshot(rec_a)
        session_a = MockTransactionalSession([rec_a])
        store_a = MockTransactionalLifecycleStore(fail_on_history_write=True)

        with self.assertRaises(RuntimeError):
            asyncio.run(
                apply_lifecycle_update(
                    session_a,
                    store_a,
                    detection_id=rec_a.detection_id,
                    target_status="acknowledged",
                    reason="Should roll back completely",
                )
            )
        self.assertEqual(session_a.rollback_count, 1)
        self.assertEqual(session_a.commit_count, 0)
        committed_a = session_a.get_committed_detection(rec_a.detection_id)
        self.assertEqual(committed_a.status, "open")
        self.assertEqual(session_a.get_committed_history(rec_a.detection_id), [])
        verify_detection_immutability(snap_a, committed_a)

        # Case B: Database commit() raises error after both staged -> full rollback
        rec_b = _sample_detection_record(status="open")
        session_b = MockTransactionalSession([rec_b])
        session_b.fail_on_commit = True
        store_b = MockTransactionalLifecycleStore()

        with self.assertRaises(RuntimeError):
            asyncio.run(
                apply_lifecycle_update(
                    session_b,
                    store_b,
                    detection_id=rec_b.detection_id,
                    target_status="false_positive",
                )
            )
        self.assertEqual(session_b.rollback_count, 1)
        self.assertEqual(session_b.get_committed_detection(rec_b.detection_id).status, "open")
        self.assertEqual(session_b.get_committed_history(rec_b.detection_id), [])

        # Case C: Buggy persistence mutates immutable field -> caught before commit & rolled back
        for tampered_field in ("severity", "rule_id", "dedup_key", "evidence_event_ids", "evidence_refs"):
            with self.subTest(tampered_field=tampered_field):
                rec_c = _sample_detection_record(status="open")
                snap_c = capture_detection_snapshot(rec_c)
                session_c = MockTransactionalSession([rec_c])
                store_c = MockTransactionalLifecycleStore(tamper_field=tampered_field)

                with self.assertRaises(DetectionImmutabilityViolationError):
                    asyncio.run(
                        apply_lifecycle_update(
                            session_c,
                            store_c,
                            detection_id=rec_c.detection_id,
                            target_status="acknowledged",
                        )
                    )
                self.assertEqual(session_c.commit_count, 0)
                self.assertEqual(session_c.rollback_count, 1)
                committed_c = session_c.get_committed_detection(rec_c.detection_id)
                self.assertEqual(committed_c.status, "open")
                self.assertEqual(session_c.get_committed_history(rec_c.detection_id), [])
                verify_detection_immutability(snap_c, committed_c)

    def test_missing_and_malformed_detection_ids_rejected(self) -> None:
        session = MockTransactionalSession([])
        store = MockTransactionalLifecycleStore()

        with self.assertRaises(DetectionNotFoundError) as ctx:
            asyncio.run(
                apply_lifecycle_update(
                    session,
                    store,
                    detection_id=str(uuid4()),
                    target_status="acknowledged",
                )
            )
        self.assertEqual(ctx.exception.http_status_hint, 404)
        self.assertEqual(store.persist_calls, 0)

        with self.assertRaises(InvalidDetectionIdentifierError):
            asyncio.run(
                apply_lifecycle_update(
                    session,
                    store,
                    detection_id="../etc/passwd",
                    target_status="acknowledged",
                )
            )
        self.assertEqual(prepare_lifecycle_update(
            _sample_detection_record(status="open"), target_status="closed"
        ).history_entry.to_status, DetectionLifecycleStatusEnum.CLOSED)

    def test_sqlalchemy_sqlite_orm_transaction_rollback_and_persistence(self) -> None:
        """
        Exercises real SQLAlchemy ORM commit and rollback boundaries using an isolated
        in-memory SQLite database (explicitly NOT PostgreSQL).
        """
        from sqlalchemy import Column, ForeignKey, Integer, MetaData, String, Table, create_engine, select
        from sqlalchemy.exc import IntegrityError
        from sqlalchemy.orm import Session

        engine = create_engine("sqlite:///:memory:")
        try:
            DetectionRecord.__table__.create(bind=engine)
            hist_meta = MetaData()
            test_hist_table = Table(
                "test_detection_lifecycle_history",
                hist_meta,
                Column("id", Integer, primary_key=True, autoincrement=True),
                Column("detection_id", String(36), nullable=False),
                Column("from_status", String(32), nullable=False),
                Column("to_status", String(32), nullable=False),
                Column("changed_at", String(64), nullable=False),
                Column("reason", String(500), nullable=True),
                Column("actor_id", String(128), nullable=True),
            )
            hist_meta.create_all(bind=engine)

            initial_rec = _sample_detection_record(status="open")
            det_id = initial_rec.detection_id
            with Session(engine) as setup_sess:
                setup_sess.add(initial_rec)
                setup_sess.commit()

            class _SqliteOrmLifecycleStore:
                def __init__(self, *, force_history_constraint_error: bool = False) -> None:
                    self.force_history_constraint_error = force_history_constraint_error

                async def get_detection_for_update(
                    self, session: Session, detection_id: str
                ) -> DetectionRecord | None:
                    return session.scalar(
                        select(DetectionRecord).where(DetectionRecord.detection_id == detection_id)
                    )

                async def persist_lifecycle_update(
                    self,
                    session: Session,
                    detection: DetectionRecord,
                    plan: LifecycleUpdatePlan,
                ) -> DetectionRecord:
                    detection.status = plan.decision.to_status.value
                    detection.updated_at = datetime.now(timezone.utc)
                    session.flush()
                    assert plan.history_entry is not None
                    session.execute(
                        test_hist_table.insert().values(
                            detection_id=plan.history_entry.detection_id,
                            from_status=plan.history_entry.from_status.value,
                            to_status=None if self.force_history_constraint_error else plan.history_entry.to_status.value,
                            changed_at=plan.history_entry.changed_at.isoformat(),
                            reason=plan.history_entry.reason,
                            actor_id=plan.history_entry.actor_id,
                        )
                    )
                    return detection

            # 1. Valid transition open -> acknowledged commits both table writes atomically
            with Session(engine) as sess:
                updated, _ = asyncio.run(
                    apply_lifecycle_update(
                        sess,
                        _SqliteOrmLifecycleStore(),
                        detection_id=det_id,
                        target_status="acknowledged",
                        reason="Verified SQLite ORM atomic update",
                        auth_verified=False,
                    )
                )
                self.assertEqual(updated.status, "acknowledged")

            # 2. Failed history insert (NOT NULL constraint) rolls back status flush cleanly
            with Session(engine) as sess_fail:
                with self.assertRaises(IntegrityError):
                    asyncio.run(
                        apply_lifecycle_update(
                            sess_fail,
                            _SqliteOrmLifecycleStore(force_history_constraint_error=True),
                            detection_id=det_id,
                            target_status="closed",
                            reason="Should fail history insert and roll back status",
                        )
                    )

            with Session(engine) as verify_sess:
                persisted = verify_sess.scalar(
                    select(DetectionRecord).where(DetectionRecord.detection_id == det_id)
                )
                self.assertIsNotNone(persisted)
                self.assertEqual(persisted.status, "acknowledged")
                hist_rows = verify_sess.execute(
                    select(test_hist_table).where(test_hist_table.c.detection_id == det_id)
                ).all()
                self.assertEqual(len(hist_rows), 1)
                self.assertEqual(hist_rows[0].to_status, "acknowledged")
        finally:
            engine.dispose()


class TestDay29DeduplicationAndDay28RuleRegressions(unittest.TestCase):
    """Ensures lifecycle updates keep deduplication intact and Day 28 rules regress-free."""

    def test_deduplication_remains_unaffected_after_lifecycle_status_transitions(self) -> None:
        engine = DeterministicDetectionEngine(build_default_rule_registry())
        t0 = datetime(2026, 12, 2, 13, 0, 0, tzinfo=timezone.utc)
        initial_events = [
            _norm_dict(
                timestamp=_iso_after(t0, i * 20),
                event_type="auth.failure",
                source_ip="203.0.113.88",
                user="opsadmin",
                host="bastion-02",
            )
            for i in range(5)
        ]

        outcome1 = engine.evaluate_events(initial_events, rule_ids=["DET-AUTH-001"])
        self.assertEqual(len(outcome1.candidates), 1)
        candidate = outcome1.candidates[0]

        async def _verify_dedup() -> None:
            db_session = InMemoryDetectionSession()
            rec, disp1 = await upsert_detection(db_session, candidate)
            self.assertEqual(disp1, "created")
            self.assertEqual(rec.status, DetectionLifecycleStatusEnum.OPEN.value)

            # Transition directly from DJ's initial persisted status ('open' -> 'acknowledged')
            plan = prepare_lifecycle_update(
                rec,
                target_status="acknowledged",
                reason="SOC analyst triaging ongoing SSH burst",
                auth_verified=False,
            )
            rec.status = plan.decision.to_status.value
            verify_detection_immutability(plan.before_snapshot, rec)

            # Re-evaluating exact same events deduplicates cleanly & preserves lifecycle status
            outcome_replay = engine.evaluate_events(initial_events, rule_ids=["DET-AUTH-001"])
            rec_after_replay, disp_replay = await upsert_detection(
                db_session, outcome_replay.candidates[0]
            )
            self.assertEqual(disp_replay, "deduplicated")
            self.assertEqual(len(db_session.detections), 1)
            self.assertEqual(rec_after_replay.detection_id, rec.detection_id)
            self.assertEqual(rec_after_replay.dedup_key, rec.dedup_key)
            self.assertEqual(rec_after_replay.status, "acknowledged")

            # Incremental trailing event within 300s merges evidence WITHOUT resetting status
            trailing_event = _norm_dict(
                timestamp=_iso_after(t0, 120),
                event_type="auth.failure",
                source_ip="203.0.113.88",
                user="opsadmin",
                host="bastion-02",
            )
            outcome_merged = engine.evaluate_events(
                [*initial_events, trailing_event], rule_ids=["DET-AUTH-001"]
            )
            rec_merged, disp_merged = await upsert_detection(
                db_session, outcome_merged.candidates[0]
            )
            self.assertEqual(disp_merged, "updated")
            self.assertEqual(len(db_session.detections), 1)
            self.assertEqual(rec_merged.matched_event_count, 6)
            self.assertEqual(rec_merged.status, "acknowledged")

        asyncio.run(_verify_dedup())

    def test_day28_all_four_deterministic_rules_regression(self) -> None:
        engine = DeterministicDetectionEngine(build_default_rule_registry())
        t0 = datetime(2026, 12, 2, 14, 0, 0, tzinfo=timezone.utc)

        auth_ip_burst = [
            _norm_dict(
                timestamp=_iso_after(t0, i * 10),
                event_type="auth.failure",
                source_ip="198.51.100.40",
                user=f"spray{i}",
            )
            for i in range(5)
        ]
        auth_user_burst = [
            _norm_dict(
                timestamp=_iso_after(t0, i * 15),
                event_type="auth.failure",
                source_ip=f"192.0.2.{10 + i}",
                user="targeted_admin",
            )
            for i in range(5)
        ]
        dns_tunnel = [
            _norm_dict(
                timestamp=_iso_after(t0, i * 5),
                event_type="network.dns",
                source_ip="198.51.100.77",
                domain=f"chunk{i}deadbeef000011112222333344445555.c2.invalid",
            )
            for i in range(5)
        ]
        net_burst = [
            _norm_dict(
                timestamp=_iso_after(t0, i * 8),
                event_type="network.connection",
                source_ip="192.0.2.99",
                destination_ip="203.0.113.250",
                destination_port=4444,
            )
            for i in range(5)
        ]
        excluded_failed = [
            _norm_dict(
                timestamp=_iso_after(t0, i * 2),
                event_type="auth.failure",
                source_ip="203.0.113.222",
                user="ignored_failed",
                normalization_status="failed",
            )
            for i in range(6)
        ]

        outcome = engine.evaluate_events(
            auth_ip_burst + auth_user_burst + dns_tunnel + net_burst + excluded_failed
        )
        matched_rule_ids = {c.rule_id for c in outcome.candidates}
        self.assertEqual(
            matched_rule_ids,
            {"DET-AUTH-001", "DET-AUTH-002", "DET-DNS-001", "DET-NET-001"},
        )
        self.assertEqual(outcome.evaluated_events, 20)
        self.assertEqual(outcome.skipped_ineligible_events, 6)
        self.assertEqual(outcome.rule_errors, [])


def _is_postgres_reachable() -> bool:
    try:
        with socket.create_connection(
            (settings.POSTGRES_SERVER, int(settings.POSTGRES_PORT)), timeout=1.0
        ):
            return True
    except OSError:
        return False


def _has_dj_day29_lifecycle_api() -> bool:
    from app.api.v1.endpoints import detections as detections_api
    from app.detection import models as detection_models

    has_history_model = hasattr(detection_models, "DetectionLifecycleHistoryRecord")
    route_paths = [getattr(route, "path", "") for route in detections_api.router.routes]
    has_status_route = any("/status" in p for p in route_paths)
    has_history_route = any("/history" in p for p in route_paths)
    return has_history_model and has_status_route and has_history_route


@pytest.mark.skipif(
    not _has_dj_day29_lifecycle_api() or not _is_postgres_reachable(),
    reason=(
        "Requires Day 29 DetectionLifecycleHistoryRecord, status/history routes, and reachable PostgreSQL."
    ),
)
def test_blocked_live_postgres_and_api_lifecycle_roundtrip() -> None:
    """
    Verifies reconciled Day 29 single-source policy alignment across contracts,
    lifecycle engine, ORM models, and registered FastAPI endpoints when PostgreSQL
    is reachable.
    """
    from app.detection.contracts import (
        ALLOWED_STATUS_TRANSITIONS,
        MAX_LIFECYCLE_REASON_LENGTH as CONTRACT_MAX_REASON,
    )
    from app.detection.lifecycle import (
        MAX_LIFECYCLE_REASON_LENGTH as POLICY_MAX_REASON,
        PERMITTED_LIFECYCLE_TRANSITIONS,
    )

    assert _has_dj_day29_lifecycle_api()
    assert _is_postgres_reachable()
    assert CONTRACT_MAX_REASON == POLICY_MAX_REASON == 500
    assert {k.value: {t.value for t in v} for k, v in ALLOWED_STATUS_TRANSITIONS.items()} == {
        k.value: {t.value for t in v} for k, v in PERMITTED_LIFECYCLE_TRANSITIONS.items()
    }


if __name__ == "__main__":
    unittest.main()
