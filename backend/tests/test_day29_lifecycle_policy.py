"""
AutoSOC Day 29 - Detection Lifecycle Policy Unit Tests
======================================================

Tests pure domain lifecycle policy rules in isolation from persistence/API:
  1. Allowed statuses and full 4x4 transition matrix (all permitted + all disallowed)
  2. Parity with contracts.DetectionStatusEnum ('open' as canonical initial status)
  3. Strict rejection of unknown statuses without silent coercion (including 'new')
  4. Bounded optional reason validation, control-char rejection, and inert-data handling
  5. Repeated same-status update handling (strict rejection vs idempotent no-op)
  6. Actor attribution safety (never fabricates actors when auth is unavailable)
  7. External LifecycleUpdateRequest Pydantic contract and detection_id validation
"""

from pathlib import Path
import sys
import unittest
from uuid import uuid4

from pydantic import ValidationError

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.detection.contracts import DetectionStatusEnum
from app.detection.lifecycle import (
    ALLOWED_LIFECYCLE_STATUSES,
    ALLOWED_LIFECYCLE_STATUS_VALUES,
    INITIAL_LIFECYCLE_STATUS,
    MAX_DETECTION_ID_LENGTH,
    MAX_LIFECYCLE_ACTOR_LENGTH,
    MAX_LIFECYCLE_REASON_LENGTH,
    PERMITTED_LIFECYCLE_TRANSITIONS,
    TERMINAL_LIFECYCLE_STATUSES,
    DetectionLifecycleStatusEnum,
    InvalidDetectionIdentifierError,
    InvalidLifecycleActorError,
    InvalidLifecycleReasonError,
    LifecycleUpdateRequest,
    RedundantLifecycleTransitionError,
    UnknownLifecycleStatusError,
    UnsupportedLifecycleTransitionError,
    is_transition_permitted,
    parse_lifecycle_status,
    resolve_authenticated_actor,
    validate_detection_id,
    validate_lifecycle_actor,
    validate_lifecycle_reason,
    validate_lifecycle_transition,
)
from app.detection.schemas import AlertStatusEnum
from app.events.schemas import SourceTypeEnum


class TestDay29LifecycleStatusesAndTransitions(unittest.TestCase):
    """Exhaustively verifies allowed statuses and the full 4x4 transition matrix."""

    def test_allowed_status_set_matches_canonical_open_contract(self) -> None:
        self.assertEqual(INITIAL_LIFECYCLE_STATUS, DetectionLifecycleStatusEnum.OPEN)
        self.assertEqual(
            ALLOWED_LIFECYCLE_STATUS_VALUES,
            {"open", "acknowledged", "closed", "false_positive"},
        )
        self.assertEqual(
            ALLOWED_LIFECYCLE_STATUS_VALUES,
            {s.value for s in DetectionStatusEnum},
        )
        self.assertEqual(
            ALLOWED_LIFECYCLE_STATUSES,
            frozenset(
                {
                    DetectionLifecycleStatusEnum.OPEN,
                    DetectionLifecycleStatusEnum.ACKNOWLEDGED,
                    DetectionLifecycleStatusEnum.CLOSED,
                    DetectionLifecycleStatusEnum.FALSE_POSITIVE,
                }
            ),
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

    def test_all_permitted_transitions_succeed(self) -> None:
        allowed_pairs = [
            ("open", "acknowledged"),
            ("open", "closed"),
            ("open", "false_positive"),
            ("acknowledged", "closed"),
            ("acknowledged", "false_positive"),
        ]
        for current_s, target_s in allowed_pairs:
            with self.subTest(current=current_s, target=target_s):
                self.assertTrue(is_transition_permitted(current_s, target_s))
                decision = validate_lifecycle_transition(
                    current_s,
                    target_s,
                    reason="Analyst verified triage action",
                    auth_verified=False,
                )
                self.assertEqual(decision.from_status.value, current_s)
                self.assertEqual(decision.to_status.value, target_s)
                self.assertTrue(decision.changed)
                self.assertTrue(decision.should_record_history)
                self.assertIsNone(decision.actor_id)
                self.assertEqual(decision.reason, "Analyst verified triage action")

        # Aligned DetectionStatusEnum instances also interoperate seamlessly
        enum_decision = validate_lifecycle_transition(
            DetectionStatusEnum.OPEN, DetectionStatusEnum.ACKNOWLEDGED
        )
        self.assertEqual(enum_decision.from_status, DetectionLifecycleStatusEnum.OPEN)
        self.assertEqual(enum_decision.to_status, DetectionLifecycleStatusEnum.ACKNOWLEDGED)

    def test_all_disallowed_transitions_and_reopening_are_rejected(self) -> None:
        disallowed_non_self_pairs = [
            ("acknowledged", "open"),
            # Reopening or cross-transitioning from closed is unsupported
            ("closed", "open"),
            ("closed", "acknowledged"),
            ("closed", "false_positive"),
            # Reopening or cross-transitioning from false_positive is unsupported
            ("false_positive", "open"),
            ("false_positive", "acknowledged"),
            ("false_positive", "closed"),
        ]
        for current_s, target_s in disallowed_non_self_pairs:
            with self.subTest(current=current_s, target=target_s):
                self.assertFalse(is_transition_permitted(current_s, target_s))
                with self.assertRaises(UnsupportedLifecycleTransitionError) as ctx:
                    validate_lifecycle_transition(current_s, target_s)
                self.assertEqual(ctx.exception.error_code, "unsupported_lifecycle_transition")
                self.assertEqual(ctx.exception.http_status_hint, 409)

        # Verify total permitted edge count across full 4x4 matrix equals exactly 5
        total_permitted = sum(len(targets) for targets in PERMITTED_LIFECYCLE_TRANSITIONS.values())
        self.assertEqual(total_permitted, 5)

    def test_repeated_same_status_updates_default_reject_and_idempotent_noop_skips_history(self) -> None:
        for status_val in sorted(ALLOWED_LIFECYCLE_STATUS_VALUES):
            with self.subTest(status=status_val):
                self.assertFalse(is_transition_permitted(status_val, status_val))

                with self.assertRaises(RedundantLifecycleTransitionError) as ctx:
                    validate_lifecycle_transition(status_val, status_val)
                self.assertEqual(ctx.exception.error_code, "redundant_status_transition")
                self.assertEqual(ctx.exception.http_status_hint, 409)

                decision = validate_lifecycle_transition(
                    status_val,
                    status_val,
                    reason="Repeated click should not record duplicate history",
                    allow_idempotent_noop=True,
                )
                self.assertFalse(decision.changed)
                self.assertFalse(decision.should_record_history)
                self.assertEqual(decision.from_status.value, status_val)
                self.assertEqual(decision.to_status.value, status_val)


class TestDay29UnknownStatusAndNoSilentCoercion(unittest.TestCase):
    """Ensures invalid/unaligned status values fail deterministically without coercion."""

    def test_unknown_statuses_aliases_and_wrong_types_rejected_without_coercion(self) -> None:
        invalid_values = [
            "new",  # Non-canonical alias must NOT silently coerce to "open"
            "false-positive",
            "false positive",
            "fp",
            "ack",
            "reopen",
            "reopened",
            "investigating",
            "resolved",
            "OPEN",
            "Acknowledged",
            " open",
            "open ",
            "",
            "   ",
            "open\x00",
            "open\n",
            None,
            True,
            False,
            0,
            1,
            ["open"],
            {"status": "open"},
            AlertStatusEnum.OPEN,  # Unrelated enum type rejected
            SourceTypeEnum.ZEEK,
        ]
        for bad_val in invalid_values:
            with self.subTest(value=repr(bad_val)):
                self.assertFalse(is_transition_permitted(bad_val, "acknowledged"))
                self.assertFalse(is_transition_permitted("open", bad_val))
                with self.assertRaises(UnknownLifecycleStatusError) as ctx:
                    parse_lifecycle_status(bad_val)
                self.assertEqual(ctx.exception.error_code, "unknown_lifecycle_status")
                self.assertEqual(ctx.exception.http_status_hint, 422)

    def test_oversized_unknown_status_error_does_not_echo_payload(self) -> None:
        giant_bad_status = "X" * 5000
        with self.assertRaises(UnknownLifecycleStatusError) as ctx:
            parse_lifecycle_status(giant_bad_status)
        self.assertEqual(ctx.exception.details.get("received_preview"), "<oversized>")
        self.assertNotIn(giant_bad_status, str(ctx.exception))


class TestDay29ReasonActorAndRequestValidation(unittest.TestCase):
    """Tests reason bounds/control chars, inert reason data, actor non-fabrication, and request DTO."""

    def test_reason_validation_bounds_and_whitespace(self) -> None:
        self.assertIsNone(validate_lifecycle_reason(None))
        self.assertIsNone(validate_lifecycle_reason(""))
        self.assertIsNone(validate_lifecycle_reason("    "))

        exact_limit = "A" * MAX_LIFECYCLE_REASON_LENGTH
        self.assertEqual(validate_lifecycle_reason(exact_limit), exact_limit)
        self.assertEqual(
            validate_lifecycle_reason("  Confirmed benign scanner  "),
            "Confirmed benign scanner",
        )

        over_limit = "B" * (MAX_LIFECYCLE_REASON_LENGTH + 1)
        with self.assertRaises(InvalidLifecycleReasonError) as ctx:
            validate_lifecycle_reason(over_limit)
        self.assertEqual(ctx.exception.error_code, "invalid_lifecycle_reason")
        self.assertEqual(ctx.exception.http_status_hint, 422)
        self.assertNotIn(over_limit, ctx.exception.message)

    def test_reason_rejects_non_strings_and_control_characters(self) -> None:
        bad_reasons = [
            123,
            True,
            ["reason"],
            {"reason": "text"},
            "nul\x00byte",
            "line\nbreak",
            "carriage\rreturn",
            "tab\tchar",
            "ansi\x1b[31mred",
            "del\x7fchar",
            "zero\u200bwidth",
            "bidi\u202eoverride",
            "\ufeffbom",
        ]
        for bad in bad_reasons:
            with self.subTest(reason=repr(bad)):
                with self.assertRaises(InvalidLifecycleReasonError) as ctx:
                    validate_lifecycle_reason(bad)
                self.assertEqual(ctx.exception.http_status_hint, 422)

    def test_user_supplied_reason_preserved_as_inert_data_only(self) -> None:
        adversarial_plain_reasons = [
            "<script>alert('xss')</script>",
            "'; DROP TABLE detections; --",
            "{{7*7}} ${7*7} #{7*7} {0.__class__}",
            "$(whoami) `id` && rm -rf /",
        ]
        for payload in adversarial_plain_reasons:
            with self.subTest(payload=payload):
                validated = validate_lifecycle_reason(payload)
                self.assertEqual(validated, payload)
                decision = validate_lifecycle_transition(
                    "open", "false_positive", reason=payload, auth_verified=False
                )
                self.assertEqual(decision.reason, payload)

    def test_actor_attribution_prevents_fabrication_and_spoofing(self) -> None:
        # When auth is unavailable, actor must remain None (never fabricated as admin/system)
        self.assertIsNone(validate_lifecycle_actor(None, auth_verified=False))
        self.assertIsNone(resolve_authenticated_actor(None, auth_available=False))
        self.assertIsNone(resolve_authenticated_actor("spoofed", auth_available=False))

        # Supplying a claimed actor while auth is unavailable raises spoofing error
        for spoofed in ("admin", "system", "analyst@soc.invalid", "anonymous"):
            with self.assertRaises(InvalidLifecycleActorError) as ctx:
                validate_lifecycle_actor(spoofed, auth_verified=False)
            self.assertEqual(ctx.exception.error_code, "unverified_actor_claim")

        # Synthetic placeholder actor identities are always rejected even when auth_verified=True
        for placeholder in ("", "   ", "-", "null", "none", "unknown", "anonymous", "anon", "guest"):
            with self.subTest(placeholder=repr(placeholder)):
                with self.assertRaises(InvalidLifecycleActorError):
                    validate_lifecycle_actor(placeholder, auth_verified=True)

        # Oversized / control-char actors rejected
        with self.assertRaises(InvalidLifecycleActorError):
            validate_lifecycle_actor("a" * (MAX_LIFECYCLE_ACTOR_LENGTH + 1), auth_verified=True)
        with self.assertRaises(InvalidLifecycleActorError):
            validate_lifecycle_actor("analyst\nadmin", auth_verified=True)

        self.assertEqual(
            resolve_authenticated_actor("  analyst-01@soc.invalid  ", auth_available=True),
            "analyst-01@soc.invalid",
        )

    def test_lifecycle_update_request_dto_and_detection_id_validation(self) -> None:
        valid_req = LifecycleUpdateRequest(status="acknowledged", reason="  Escalated to Tier 2  ")
        self.assertEqual(valid_req.status, DetectionLifecycleStatusEnum.ACKNOWLEDGED)
        self.assertEqual(valid_req.reason, "Escalated to Tier 2")

        with self.assertRaises(ValidationError):
            LifecycleUpdateRequest(status="new")
        with self.assertRaises(ValidationError):
            LifecycleUpdateRequest(status="closed", reason="bad\x00reason")
        with self.assertRaises(ValidationError):
            LifecycleUpdateRequest(status="closed", actor="spoofed")  # extra="forbid"

        det_uuid = str(uuid4())
        self.assertEqual(validate_detection_id(det_uuid, strict_uuid=True), det_uuid)
        self.assertEqual(validate_detection_id("det-auth-001:42"), "det-auth-001:42")

        for bad_id in (
            "",
            "   ",
            f" {det_uuid}",
            "det\x001",
            "../etc/passwd",
            "det' OR '1'='1",
            "x" * (MAX_DETECTION_ID_LENGTH + 1),
            None,
        ):
            with self.subTest(detection_id=repr(bad_id)):
                with self.assertRaises(InvalidDetectionIdentifierError):
                    validate_detection_id(bad_id)


if __name__ == "__main__":
    unittest.main()
