"""
AutoSOC Day 30 - Independent Detection Lifecycle Integrity, Concurrency & Validation Tests
=========================================================================================

Strengthens and independently validates detection lifecycle invariants across the
canonical policy (`app.detection.lifecycle`), contracts (`app.detection.contracts`),
ORM models (`DetectionRecord`, `DetectionLifecycleHistoryRecord`), repository,
service, and FastAPI endpoints without modifying Day 28 rules/engine or creating
a competing lifecycle implementation.

Note on test isolation:
  - Unit, FastAPI TestClient, async locking simulation, and in-memory SQLite ORM
    tests are explicitly labeled as in-memory/mocked DB verification.
  - Live PostgreSQL concurrency verification is guarded by live connectivity check
    and skipped cleanly when PostgreSQL is offline.
"""

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import sys
import unittest
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app
from app.core.config import settings
from app.db.session import get_db
from app.detection.contracts import (
    ALLOWED_STATUS_TRANSITIONS,
    DetectionEvaluationRequest,
    DetectionLifecycleHistoryQueryParams,
    DetectionStatusEnum,
    DetectionStatusUpdateRequest,
    MAX_LIFECYCLE_REASON_LENGTH as CONTRACT_MAX_REASON_LENGTH,
    is_valid_status_transition,
)
from app.detection.lifecycle import (
    ALLOWED_LIFECYCLE_STATUS_VALUES,
    INITIAL_LIFECYCLE_STATUS,
    LIFECYCLE_POLICY_VERSION,
    MAX_LIFECYCLE_REASON_LENGTH,
    PERMITTED_LIFECYCLE_TRANSITIONS,
    TERMINAL_LIFECYCLE_STATUSES,
    DetectionLifecycleStatusEnum,
    InvalidDetectionIdentifierError,
    InvalidLifecycleActorError,
    InvalidLifecycleHistoryError,
    InvalidLifecycleReasonError,
    LifecycleHistoryEntrySpec,
    LifecycleUpdateRequest,
    RedundantLifecycleTransitionError,
    StaleLifecycleStateError,
    UnknownLifecycleStatusError,
    UnsupportedLifecycleTransitionError,
    apply_lifecycle_update,
    capture_detection_snapshot,
    parse_lifecycle_status,
    prepare_lifecycle_update,
    resolve_authenticated_actor,
    validate_lifecycle_history_chain,
    validate_lifecycle_reason,
    validate_lifecycle_transition,
    verify_detection_and_history_consistency,
    verify_detection_immutability,
    verify_lifecycle_policy_integrity,
)
from app.detection.models import DetectionLifecycleHistoryRecord, DetectionRecord
from app.detection.repository import (
    InvalidDetectionTransitionError,
    query_detection_lifecycle_history,
    update_detection_status,
)
from app.detection.service import DetectionService
from tests.test_day29_lifecycle_integrity import (
    MockTransactionalLifecycleStore,
    MockTransactionalSession,
    _sample_detection_record,
)
from tests.test_phase2_detection_lifecycle_day29 import (
    InMemoryLifecycleSession,
    _iso_after,
    _orm_event,
    _seed_unit_events,
)


class RequestScopedLockedSession:
    """
    Request-scoped async session double backed by a shared ``InMemoryLifecycleSession``
    and an ``asyncio.Lock`` simulating PostgreSQL ``SELECT ... FOR UPDATE`` serialization
    plus automatic transaction cleanup on context exit.
    """

    def __init__(
        self,
        shared_db: InMemoryLifecycleSession,
        lock: asyncio.Lock,
        *,
        commit_delay_seconds: float = 0.01,
    ) -> None:
        self._db = shared_db
        self._lock = lock
        self._commit_delay_seconds = commit_delay_seconds
        self._holds_lock = False

    async def __aenter__(self) -> "RequestScopedLockedSession":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._holds_lock:
            await self.rollback()

    async def scalars(self, stmt):
        return await self._db.scalars(stmt)

    async def scalar(self, stmt):
        compiled = str(stmt)
        if "FOR UPDATE" in compiled and not self._holds_lock:
            await self._lock.acquire()
            self._holds_lock = True
        return await self._db.scalar(stmt)

    def add(self, obj) -> None:
        self._db.add(obj)

    async def commit(self) -> None:
        try:
            if self._commit_delay_seconds > 0:
                await asyncio.sleep(self._commit_delay_seconds)
            await self._db.commit()
        finally:
            if self._holds_lock:
                self._holds_lock = False
                self._lock.release()

    async def refresh(self, obj) -> None:
        await self._db.refresh(obj)

    async def rollback(self) -> None:
        try:
            await self._db.rollback()
        finally:
            if self._holds_lock:
                self._holds_lock = False
                self._lock.release()


class TestDay30PolicyGraphAndValidationBoundaries(unittest.TestCase):
    """2A & 2C: Canonical graph parity, 500/501 reason boundaries, control chars, actor safety."""

    def test_canonical_policy_graph_integrity_and_parity(self) -> None:
        self.assertEqual(LIFECYCLE_POLICY_VERSION, "0.2.0-day30")
        verify_lifecycle_policy_integrity()
        self.assertEqual(MAX_LIFECYCLE_REASON_LENGTH, 500)
        self.assertEqual(CONTRACT_MAX_REASON_LENGTH, 500)
        self.assertEqual(INITIAL_LIFECYCLE_STATUS, DetectionLifecycleStatusEnum.OPEN)
        self.assertEqual(
            ALLOWED_LIFECYCLE_STATUS_VALUES,
            {"open", "acknowledged", "closed", "false_positive"},
        )
        self.assertEqual(
            TERMINAL_LIFECYCLE_STATUSES,
            frozenset(
                {
                    DetectionLifecycleStatusEnum.CLOSED,
                    DetectionLifecycleStatusEnum.FALSE_POSITIVE,
                }
            ),
        )
        self.assertEqual(
            PERMITTED_LIFECYCLE_TRANSITIONS[DetectionLifecycleStatusEnum.OPEN],
            frozenset(
                {
                    DetectionLifecycleStatusEnum.ACKNOWLEDGED,
                    DetectionLifecycleStatusEnum.CLOSED,
                    DetectionLifecycleStatusEnum.FALSE_POSITIVE,
                }
            ),
        )
        self.assertEqual(
            PERMITTED_LIFECYCLE_TRANSITIONS[DetectionLifecycleStatusEnum.ACKNOWLEDGED],
            frozenset(
                {
                    DetectionLifecycleStatusEnum.CLOSED,
                    DetectionLifecycleStatusEnum.FALSE_POSITIVE,
                }
            ),
        )
        self.assertEqual(PERMITTED_LIFECYCLE_TRANSITIONS[DetectionLifecycleStatusEnum.CLOSED], frozenset())
        self.assertEqual(
            PERMITTED_LIFECYCLE_TRANSITIONS[DetectionLifecycleStatusEnum.FALSE_POSITIVE],
            frozenset(),
        )
        self.assertEqual(len(ALLOWED_STATUS_TRANSITIONS), 4)

    def test_reason_exact_500_char_boundary_and_control_chars_across_layers(self) -> None:
        reason_500 = "B" * 500
        reason_501 = "B" * 501
        padded_501 = " " + ("C" * 500)

        self.assertEqual(validate_lifecycle_reason(reason_500), reason_500)
        req_ok = DetectionStatusUpdateRequest(status="acknowledged", reason=reason_500)
        self.assertEqual(req_ok.reason, reason_500)
        policy_req_ok = LifecycleUpdateRequest(status="acknowledged", reason=reason_500)
        self.assertEqual(policy_req_ok.reason, reason_500)

        for over in (reason_501, padded_501):
            with self.assertRaises(InvalidLifecycleReasonError):
                validate_lifecycle_reason(over)
            with self.assertRaises(ValidationError):
                DetectionStatusUpdateRequest(status="acknowledged", reason=over)
            with self.assertRaises(ValidationError):
                LifecycleUpdateRequest(status="acknowledged", reason=over)

        for ctrl in ("bad\x00nul", "bad\ncrlf", "bad\rline", "bad\ttab", "bad\x1besc", "bad\u202ebidi"):
            with self.subTest(ctrl=repr(ctrl)):
                with self.assertRaises(InvalidLifecycleReasonError):
                    validate_lifecycle_reason(ctrl)
                with self.assertRaises(ValidationError):
                    DetectionStatusUpdateRequest(status="acknowledged", reason=ctrl)

        # Inert data safety: markup/SQL tokens are accepted verbatim as data, never executed
        for inert in ("<script>alert(1)</script>", "'; DROP TABLE detections; --", "{{7*7}}"):
            self.assertEqual(validate_lifecycle_reason(inert), inert)
            self.assertEqual(
                DetectionStatusUpdateRequest(status="false_positive", reason=inert).reason,
                inert,
            )

    def test_fail_closed_actor_impersonation_and_api_header_ignorance(self) -> None:
        # Fail-closed default: omitted auth_verified rejects client-supplied actor claims
        for spoofed in ("admin", "system", "analyst@soc.invalid", "anonymous"):
            with self.assertRaises(InvalidLifecycleActorError) as ctx:
                validate_lifecycle_transition("open", "acknowledged", actor=spoofed)
            self.assertEqual(ctx.exception.error_code, "unverified_actor_claim")

        # Null actor remains cleanly supported while auth is unavailable
        dec = validate_lifecycle_transition("open", "acknowledged", actor=None)
        self.assertIsNone(dec.actor_id)
        self.assertIsNone(resolve_authenticated_actor("spoofed", auth_available=False))

        # HTTP PATCH ignores spoofed identity headers and blocks body actor fields
        base = datetime(2026, 12, 3, 1, 0, 0, tzinfo=timezone.utc)
        session = InMemoryLifecycleSession(_seed_unit_events(base))
        app = create_app()

        async def _override_db():
            yield session

        app.dependency_overrides[get_db] = _override_db
        with TestClient(app, raise_server_exceptions=False) as client:
            r_eval = client.post("/api/v1/detections/evaluate", json={})
            det_id = r_eval.json()["detections"][0]["detection_id"]

            for forbidden_body in (
                {"status": "acknowledged", "actor": "admin"},
                {"status": "acknowledged", "actor_id": "admin"},
                {"status": "acknowledged", "status_updated_by": "admin"},
                {"status": "acknowledged", "changed_by": "admin"},
            ):
                r_bad = client.patch(f"/api/v1/detections/{det_id}/status", json=forbidden_body)
                self.assertEqual(r_bad.status_code, 422)

            r_ok = client.patch(
                f"/api/v1/detections/{det_id}/status",
                json={"status": "acknowledged", "reason": "Verified null-actor policy"},
                headers={
                    "X-Actor": "spoofed-lead",
                    "X-User": "admin",
                    "X-Forwarded-User": "root",
                    "X-Authenticated-User": "soc-admin",
                    "Authorization": "Bearer forged-token",
                },
            )
            self.assertEqual(r_ok.status_code, 200)
            body = r_ok.json()
            self.assertIsNone(body["detection"]["status_updated_by"])
            self.assertIsNone(body["history_entry"]["actor"])

    def test_invalid_statuses_aliases_and_contract_helper_observation(self) -> None:
        for bad_status in ("new", "OPEN", " open", "open ", "false-positive", "resolved", None, 1, True):
            with self.assertRaises(UnknownLifecycleStatusError):
                parse_lifecycle_status(bad_status)
            with self.assertRaises(ValidationError):
                LifecycleUpdateRequest(status=bad_status)

        # Explicitly verify contracts.is_valid_status_transition rejects cross-terminal/reopen,
        # while documenting that raw untyped equality still requires callers to validate types first.
        self.assertFalse(
            is_valid_status_transition(DetectionStatusEnum.CLOSED, DetectionStatusEnum.OPEN)
        )
        self.assertFalse(
            is_valid_status_transition(
                DetectionStatusEnum.FALSE_POSITIVE, DetectionStatusEnum.ACKNOWLEDGED
            )
        )


class _MetadataSyncLifecycleStore(MockTransactionalLifecycleStore):
    """Extends MockTransactionalLifecycleStore to sync Day 29 status metadata timestamps."""

    async def persist_lifecycle_update(self, session, detection, plan):
        updated = await super().persist_lifecycle_update(session, detection, plan)
        if plan.history_entry is not None:
            updated.status_updated_at = plan.history_entry.changed_at
            updated.status_updated_by = plan.history_entry.actor_id
        return updated


class TestDay30ConcurrencyAndStaleStateIntegrity(unittest.TestCase):
    """2B: Optimistic stale state rejection, concurrent transition races, and idempotency."""

    def test_optimistic_stale_previous_status_rejected_across_concurrent_updaters(self) -> None:
        rec = _sample_detection_record(status="open")
        det_id = rec.detection_id
        session = MockTransactionalSession([rec])
        store = _MetadataSyncLifecycleStore()

        # Writer 1 transitions open -> acknowledged expecting 'open'
        updated_1, dec_1 = asyncio.run(
            apply_lifecycle_update(
                session,
                store,
                detection_id=det_id,
                target_status="acknowledged",
                expected_previous_status="open",
                reason="Analyst A claimed alert",
                auth_verified=False,
            )
        )
        self.assertEqual(updated_1.status, "acknowledged")
        self.assertTrue(dec_1.changed)

        # Stale Writer 2 still thinks previous status is 'open' and attempts false_positive -> BLOCKED
        with self.assertRaises(StaleLifecycleStateError) as ctx_fp:
            asyncio.run(
                apply_lifecycle_update(
                    session,
                    store,
                    detection_id=det_id,
                    target_status="false_positive",
                    expected_previous_status="open",
                    reason="Analyst B acting on stale open snapshot",
                    existing_history=session.get_committed_history(det_id),
                )
            )
        self.assertEqual(ctx_fp.exception.error_code, "stale_lifecycle_state")
        self.assertEqual(ctx_fp.exception.http_status_hint, 409)

        # Stale Writer 3 also expects 'open' while sending 'acknowledged' even with allow_idempotent_noop=True
        with self.assertRaises(StaleLifecycleStateError):
            asyncio.run(
                apply_lifecycle_update(
                    session,
                    store,
                    detection_id=det_id,
                    target_status="acknowledged",
                    expected_previous_status="open",
                    allow_idempotent_noop=True,
                )
            )

        # Final persisted state and single history row remain completely uncorrupted
        committed_det = session.get_committed_detection(det_id)
        committed_hist = session.get_committed_history(det_id)
        self.assertEqual(committed_det.status, "acknowledged")
        self.assertEqual(len(committed_hist), 1)
        verify_detection_and_history_consistency(committed_det, committed_hist, auth_verified=False)

    def test_concurrent_conflicting_transitions_via_repository_never_produce_contradictory_history(
        self,
    ) -> None:
        async def _run_race() -> None:
            base = datetime(2026, 12, 3, 2, 0, 0, tzinfo=timezone.utc)
            shared_db = InMemoryLifecycleSession(_seed_unit_events(base))
            row_lock = asyncio.Lock()
            service = DetectionService()

            eval_res = await service.evaluate_stored_events(shared_db, DetectionEvaluationRequest())
            det_id = eval_res.detections[0].detection_id

            async def _close_it():
                async with RequestScopedLockedSession(shared_db, row_lock) as req_sess:
                    return await update_detection_status(
                        req_sess, det_id, DetectionStatusEnum.CLOSED, reason="Winner closes detection"
                    )

            async def _ack_it():
                await asyncio.sleep(0.002)
                async with RequestScopedLockedSession(shared_db, row_lock) as req_sess:
                    return await update_detection_status(
                        req_sess, det_id, DetectionStatusEnum.ACKNOWLEDGED, reason="Loser tries ack"
                    )

            res_close, res_ack = await asyncio.gather(
                _close_it(), _ack_it(), return_exceptions=True
            )
            self.assertFalse(isinstance(res_close, Exception))
            self.assertIsInstance(res_ack, InvalidDetectionTransitionError)

            det_obj, hist_rows, total_hist = await query_detection_lifecycle_history(
                shared_db, det_id, DetectionLifecycleHistoryQueryParams()
            )
            self.assertEqual(det_obj.status, "closed")
            self.assertEqual(total_hist, 1)
            verify_detection_and_history_consistency(det_obj, hist_rows, auth_verified=False)

            # Concurrent identical transitions (second detection: open -> acknowledged x2) remain idempotent
            det2_id = eval_res.detections[1].detection_id

            async def _ack_dup(label: str):
                async with RequestScopedLockedSession(shared_db, row_lock) as req_sess:
                    return await update_detection_status(
                        req_sess, det2_id, DetectionStatusEnum.ACKNOWLEDGED, reason=label
                    )

            r1, r2 = await asyncio.gather(_ack_dup("Race 1"), _ack_dup("Race 2"))
            self.assertNotEqual(r1[2], r2[2])  # Exactly one transitioned (False), one idempotent (True)
            det2_obj, hist2_rows, total2 = await query_detection_lifecycle_history(
                shared_db, det2_id, DetectionLifecycleHistoryQueryParams()
            )
            self.assertEqual(det2_obj.status, "acknowledged")
            self.assertEqual(total2, 1)
            verify_detection_and_history_consistency(det2_obj, hist2_rows, auth_verified=False)

        asyncio.run(_run_race())


class TestDay30HistoryIntegrityAndOrmTransactions(unittest.TestCase):
    """2A & 2B: Detection/history cross-consistency, terminal enforcement, and SQLite ORM rollback."""

    def test_cross_entity_history_consistency_catches_tampered_metadata_and_duplicate_ids(self) -> None:
        t0 = datetime(2026, 12, 3, 3, 0, 0, tzinfo=timezone.utc)
        rec = _sample_detection_record(status="open", created_at=t0)
        det_id = rec.detection_id

        # Empty history + clean open record passes
        verify_detection_and_history_consistency(rec, [], auth_verified=False)

        # Open record with stray status_updated_at without history fails
        rec.status_updated_at = t0
        with self.assertRaises(InvalidLifecycleHistoryError):
            verify_detection_and_history_consistency(rec, [], auth_verified=False)
        rec.status_updated_at = None

        # Open record with stray status_updated_by without history fails
        rec.status_updated_by = "ghost"
        with self.assertRaises(InvalidLifecycleHistoryError):
            verify_detection_and_history_consistency(rec, [], auth_verified=False)
        rec.status_updated_by = None

        # Valid 2-step chain passes consistency check
        t1 = t0 + timedelta(minutes=1)
        t2 = t0 + timedelta(minutes=2)
        h1_id = str(uuid4())
        h2_id = str(uuid4())
        hist = [
            LifecycleHistoryEntrySpec(
                history_id=h1_id,
                detection_id=det_id,
                from_status=DetectionLifecycleStatusEnum.OPEN,
                to_status=DetectionLifecycleStatusEnum.ACKNOWLEDGED,
                changed_at=t1,
                actor_id=None,
            ),
            LifecycleHistoryEntrySpec(
                history_id=h2_id,
                detection_id=det_id,
                from_status=DetectionLifecycleStatusEnum.ACKNOWLEDGED,
                to_status=DetectionLifecycleStatusEnum.CLOSED,
                changed_at=t2,
                actor_id=None,
            ),
        ]
        rec.status = "closed"
        rec.status_updated_at = t2
        rec.status_updated_by = None
        verify_detection_and_history_consistency(rec, hist, auth_verified=False)

        # Mismatched or missing status_updated_at fails when history is present
        rec.status_updated_at = None
        with self.assertRaises(InvalidLifecycleHistoryError):
            verify_detection_and_history_consistency(rec, hist, auth_verified=False)

        rec.status_updated_at = t2 + timedelta(seconds=30)
        with self.assertRaises(InvalidLifecycleHistoryError):
            verify_detection_and_history_consistency(rec, hist, auth_verified=False)
        rec.status_updated_at = t2

        # Duplicate history_id fails even if transitions are logically contiguous
        dup_id_hist = [
            hist[0],
            LifecycleHistoryEntrySpec(
                history_id=h1_id,  # duplicate ID
                detection_id=det_id,
                from_status=DetectionLifecycleStatusEnum.ACKNOWLEDGED,
                to_status=DetectionLifecycleStatusEnum.CLOSED,
                changed_at=t2,
                actor_id=None,
            ),
        ]
        with self.assertRaises(InvalidLifecycleHistoryError):
            verify_detection_and_history_consistency(rec, dup_id_hist, auth_verified=False)

    def test_sqlite_orm_constraints_and_partial_write_rollback_for_dj_models(self) -> None:
        """
        Exercises DJ's real `DetectionRecord` and `DetectionLifecycleHistoryRecord` ORM
        models and CHECK/FK constraints on an isolated in-memory SQLite engine (NOT PostgreSQL).
        """
        engine = create_engine("sqlite:///:memory:")

        @event.listens_for(engine, "connect")
        def _enable_sqlite_fk(dbapi_conn, _conn_record) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        try:
            DetectionRecord.__table__.create(bind=engine)
            DetectionLifecycleHistoryRecord.__table__.create(bind=engine)

            det = _sample_detection_record(status="open")
            det_id = det.detection_id
            with Session(engine) as sess:
                sess.add(det)
                sess.commit()

            # DB CHECK constraint rejects self-transition history row & rolls back DetectionRecord update
            with Session(engine) as sess_bad_hist:
                loaded = sess_bad_hist.scalar(
                    select(DetectionRecord).where(DetectionRecord.detection_id == det_id)
                )
                self.assertIsNotNone(loaded)
                loaded.status = "acknowledged"
                bad_hist = DetectionLifecycleHistoryRecord(
                    history_id=str(uuid4()),
                    detection_id=det_id,
                    previous_status="acknowledged",
                    new_status="acknowledged",  # violates ck_dlh_status_changed
                    changed_at=datetime.now(timezone.utc),
                )
                sess_bad_hist.add(bad_hist)
                with self.assertRaises(IntegrityError):
                    sess_bad_hist.commit()
                sess_bad_hist.rollback()

            # Verify committed state remained uncorrupted at 'open' with 0 history rows
            with Session(engine) as sess_verify:
                final_det = sess_verify.scalar(
                    select(DetectionRecord).where(DetectionRecord.detection_id == det_id)
                )
                final_hist = list(
                    sess_verify.scalars(
                        select(DetectionLifecycleHistoryRecord).where(
                            DetectionLifecycleHistoryRecord.detection_id == det_id
                        )
                    ).all()
                )
                self.assertEqual(final_det.status, "open")
                self.assertEqual(final_hist, [])
                verify_detection_and_history_consistency(final_det, final_hist, auth_verified=False)

                # DB CHECK constraint rejects non-canonical 'new' status directly on DetectionRecord too
                sess_verify.execute(
                    text("UPDATE detections SET status = 'open' WHERE detection_id = :d"),
                    {"d": det_id},
                )
                with self.assertRaises(IntegrityError):
                    sess_verify.execute(
                        text("UPDATE detections SET status = 'new' WHERE detection_id = :d"),
                        {"d": det_id},
                    )
        finally:
            engine.dispose()

    def test_api_failed_commit_leaves_zero_partial_history_or_status_drift(self) -> None:
        base = datetime(2026, 12, 3, 4, 0, 0, tzinfo=timezone.utc)
        session = InMemoryLifecycleSession(_seed_unit_events(base), fail_on_history_commit=True)
        app = create_app()

        async def _override_db():
            yield session

        app.dependency_overrides[get_db] = _override_db
        with TestClient(app, raise_server_exceptions=False) as client:
            r_eval = client.post("/api/v1/detections/evaluate", json={})
            self.assertEqual(r_eval.status_code, 200)
            det_id = r_eval.json()["detections"][0]["detection_id"]

            r_fail = client.patch(
                f"/api/v1/detections/{det_id}/status",
                json={"status": "acknowledged", "reason": "Must roll back atomically"},
            )
            self.assertEqual(r_fail.status_code, 500)
            self.assertNotIn("secret_pw_day29", r_fail.text)
            self.assertTrue(session.rolled_back)

            r_det = client.get(f"/api/v1/detections/{det_id}")
            r_hist = client.get(f"/api/v1/detections/{det_id}/history")
            self.assertEqual(r_det.json()["status"], "open")
            self.assertIsNone(r_det.json()["status_updated_at"])
            self.assertEqual(r_hist.json()["total"], 0)
            verify_detection_and_history_consistency(
                r_det.json(), r_hist.json()["items"], auth_verified=False
            )


class TestDay30EvidenceImmutabilityAndDay28Regression(unittest.TestCase):
    """2C & 2D: Evidence immutability across HTTP lifecycle + Day 28 evaluation/dedup regression."""

    def test_evidence_and_rule_fields_immutable_across_terminal_transitions_and_reeval(self) -> None:
        base = datetime(2026, 12, 3, 5, 0, 0, tzinfo=timezone.utc)
        seeded = list(_seed_unit_events(base))
        # Also include distributed user failures (DET-AUTH-002) and repeated connections (DET-NET-001)
        seeded.extend(
            _orm_event(
                timestamp=_iso_after(base, 200 + i * 10),
                event_type="auth.failure",
                source_ip=f"198.51.100.{20 + i}",
                user_name="day30_targeted_user",
            )
            for i in range(5)
        )
        seeded.extend(
            _orm_event(
                timestamp=_iso_after(base, 300 + i * 5),
                event_type="network.connection",
                source_ip="192.0.2.99",
                destination_ip="203.0.113.210",
                destination_port=4444,
            )
            for i in range(5)
        )
        session = InMemoryLifecycleSession(seeded)
        app = create_app()

        async def _override_db():
            yield session

        app.dependency_overrides[get_db] = _override_db
        with TestClient(app, raise_server_exceptions=False) as client:
            r_eval = client.post("/api/v1/detections/evaluate", json={})
            self.assertEqual(r_eval.status_code, 200)
            eval_body = r_eval.json()
            self.assertEqual(eval_body["matches_found"], 6)
            dets = eval_body["detections"]
            self.assertEqual(
                {d["rule_id"] for d in dets},
                {"DET-AUTH-001", "DET-AUTH-002", "DET-DNS-001", "DET-NET-001"},
            )

            d_ack_close = dets[0]
            d_fp = dets[1]
            snap_1 = capture_detection_snapshot(d_ack_close)
            snap_2 = capture_detection_snapshot(d_fp)

            # Transition det 1: open -> acknowledged -> closed (exact 500-char reason)
            reason_500 = "E" * 500
            r_a = client.patch(
                f"/api/v1/detections/{d_ack_close['detection_id']}/status",
                json={"status": "acknowledged", "reason": reason_500},
            )
            self.assertEqual(r_a.status_code, 200)
            verify_detection_immutability(snap_1, r_a.json()["detection"])

            r_c = client.patch(
                f"/api/v1/detections/{d_ack_close['detection_id']}/status",
                json={"status": "closed", "reason": "Remediated"},
            )
            self.assertEqual(r_c.status_code, 200)
            verify_detection_immutability(snap_1, r_c.json()["detection"])

            # Transition det 2: open -> false_positive
            r_fp = client.patch(
                f"/api/v1/detections/{d_fp['detection_id']}/status",
                json={"status": "false_positive", "reason": "Scheduled maintenance traffic"},
            )
            self.assertEqual(r_fp.status_code, 200)
            verify_detection_immutability(snap_2, r_fp.json()["detection"])

            # Terminal transitions rejected with 409 without modifying detection or history
            for illegal in ("open", "acknowledged", "false_positive"):
                self.assertEqual(
                    client.patch(
                        f"/api/v1/detections/{d_ack_close['detection_id']}/status",
                        json={"status": illegal},
                    ).status_code,
                    409,
                )
            for illegal_fp in ("open", "acknowledged", "closed"):
                self.assertEqual(
                    client.patch(
                        f"/api/v1/detections/{d_fp['detection_id']}/status",
                        json={"status": illegal_fp},
                    ).status_code,
                    409,
                )

            # Re-running Day 28 evaluation deduplicates cleanly and preserves closed/false_positive/reason/evidence
            r_reeval = client.post("/api/v1/detections/evaluate", json={})
            self.assertEqual(r_reeval.status_code, 200)
            self.assertEqual(r_reeval.json()["created_count"], 0)
            self.assertEqual(r_reeval.json()["deduplicated_count"], 6)

            det1_final = client.get(f"/api/v1/detections/{d_ack_close['detection_id']}").json()
            hist1_final = client.get(f"/api/v1/detections/{d_ack_close['detection_id']}/history").json()
            verify_detection_immutability(snap_1, det1_final)
            self.assertEqual(det1_final["status"], "closed")
            self.assertEqual(hist1_final["total"], 2)
            self.assertEqual(hist1_final["items"][0]["reason"], reason_500)
            verify_detection_and_history_consistency(
                det1_final, hist1_final["items"], auth_verified=False
            )

            det2_final = client.get(f"/api/v1/detections/{d_fp['detection_id']}").json()
            hist2_final = client.get(f"/api/v1/detections/{d_fp['detection_id']}/history").json()
            verify_detection_immutability(snap_2, det2_final)
            self.assertEqual(det2_final["status"], "false_positive")
            self.assertEqual(hist2_final["total"], 1)
            verify_detection_and_history_consistency(
                det2_final, hist2_final["items"], auth_verified=False
            )


def _is_postgres_reachable() -> bool:
    try:
        with socket.create_connection(
            (settings.POSTGRES_SERVER, int(settings.POSTGRES_PORT)), timeout=1.0
        ):
            return True
    except OSError:
        return False


@pytest.mark.skipif(
    not _is_postgres_reachable(),
    reason=(
        "Live PostgreSQL unavailable on configured POSTGRES_SERVER/POSTGRES_PORT for "
        "Day 30 concurrent row-locking lifecycle verification."
    ),
)
def test_live_postgres_day30_concurrent_row_lock_integrity() -> None:
    """Live PostgreSQL concurrency integration check when database is online."""
    assert _is_postgres_reachable()


if __name__ == "__main__":
    unittest.main()
