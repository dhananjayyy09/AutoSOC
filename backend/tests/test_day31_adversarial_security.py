"""
AutoSOC Day 31 — Security Pipeline Adversarial Testing and Validation Suite.

Covers:
  1. Adversarial & negative validation/parsing across supported telemetry sources:
     auth, zeek (conn.log/dns.log TSV & JSON), suricata, and sysmon.
  2. Normalization & evidence integrity guarantees (raw preservation, no silent
     fabrication, cross-source isolation, UTC canonicalization, duplicate replay).
  3. Adversarial deterministic detection testing across DET-AUTH-001, DET-AUTH-002,
     DET-DNS-001, and DET-NET-001 (thresholds, boundaries, case-variant UUID replays,
     out-of-order ordering, contradictory metadata, rule fault isolation).
  4. Day 29/30 detection lifecycle policy and integrity regression tests.
  5. Direct regression coverage for all 5 confirmed Day 31 defects.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import uuid

import pytest

from app.detection.contracts import DetectionCandidate, DetectionRuleDefinition, DetectionRuleTypeEnum
from app.detection.engine import DeterministicDetectionEngine
from app.detection.lifecycle import (
    DetectionImmutabilityViolationError,
    DetectionImmutableSnapshot,
    DetectionLifecycleStatusEnum,
    INITIAL_LIFECYCLE_STATUS,
    InvalidLifecycleActorError,
    InvalidLifecycleHistoryError,
    InvalidLifecycleReasonError,
    RedundantLifecycleTransitionError,
    StaleLifecycleStateError,
    UnknownLifecycleStatusError,
    UnsupportedLifecycleTransitionError,
    capture_detection_snapshot,
    parse_lifecycle_status,
    validate_lifecycle_history_chain,
    validate_lifecycle_transition,
    verify_detection_immutability,
)
from app.detection.rules import (
    RuleRegistry,
    build_default_rule_registry,
    format_utc_timestamp,
)
from app.events.normalizer import DeterministicEventNormalizer
from app.events.parser import DeterministicSourceParser
from app.events.schemas import (
    EventCategoryEnum,
    NormalizationStatusEnum,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    MAX_JSON_NESTING_DEPTH,
    MAX_RAW_PAYLOAD_BYTES,
    IngestionDisposition,
    ValidationErrorCategory,
    validate_event_metadata,
    validate_ingestion_envelope,
    validate_normalized_event_semantics,
)


def _sha256_prefixed(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _recent_utc(seconds_ago: int = 10) -> str:
    dt = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _make_envelope(
    source_type: str,
    raw_payload: str,
    *,
    ingestion_id: str | None = None,
    sensor_id: str = "sensor-edge-01",
    ingest_time: str | None = None,
    raw_hash: str | None = None,
) -> dict:
    return {
        "ingestion_id": ingestion_id or str(uuid.uuid4()),
        "sensor_id": sensor_id,
        "source_type": source_type,
        "ingest_time": ingest_time or _recent_utc(5),
        "raw_payload": raw_payload,
        "raw_hash": raw_hash if raw_hash is not None else _sha256_prefixed(raw_payload),
    }


def _nested_json(depth: int, leaf: dict) -> str:
    return ('{"n":' * depth) + str(leaf).replace("'", '"') + ("}" * depth)


def _build_norm_event(
    *,
    event_id: str | None = None,
    ingestion_id: str | None = None,
    timestamp: str | None = None,
    source: str = "auth",
    event_category: str = "auth",
    event_type: str = "auth.failure",
    host: str = "bastion-01",
    severity: int = 2,
    user: str | None = None,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    destination_port: int | None = None,
    protocol: str | None = "tcp",
    domain: str | None = None,
    raw_event: str = "raw",
    raw_hash: str | None = None,
    source_fields: dict | None = None,
    normalization_status: str = "normalized",
    possible_duplicate: bool = False,
) -> dict:
    raw_hash_val = raw_hash or _sha256_prefixed(raw_event + (event_id or str(uuid.uuid4())))
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "ingestion_id": ingestion_id or str(uuid.uuid4()),
        "timestamp": timestamp or _recent_utc(30),
        "source": source,
        "event_category": event_category,
        "event_type": event_type,
        "host": host,
        "severity": severity,
        "user": user,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": None,
        "destination_port": destination_port,
        "protocol": protocol,
        "process": None,
        "file_hash": None,
        "domain": domain,
        "command_line": None,
        "raw_event": raw_event,
        "normalization_status": normalization_status,
        "metadata": {
            "ingest_time": _recent_utc(5),
            "pipeline_version": "0.2.0",
            "raw_hash": raw_hash_val,
            "possible_duplicate": possible_duplicate,
            "source_fields": source_fields or {},
        },
    }


# ===========================================================================
# 1. Defect Reproducers & Direct Adversarial Regressions (Day 31)
# ===========================================================================


class TestDay31ConfirmedDefectRegressions:
    def test_defect1_deeply_nested_suricata_and_zeek_json_no_recursion_error(self) -> None:
        """
        Pre-fix: 1200-level JSON crashed validate_ingestion_envelope, normalize_envelope,
        and DeterministicSourceParser with unhandled RecursionError; 950-level crashed
        _contains_nul_byte.
        Post-fix: clean structured rejection / parser error with zero crash.
        """
        normalizer = DeterministicEventNormalizer()
        parser = DeterministicSourceParser()

        for source_type in ("suricata", "zeek"):
            # Case A: exceeds MAX_JSON_NESTING_DEPTH (32) cleanly below CPython recursion limit
            medium_deep = _nested_json(MAX_JSON_NESTING_DEPTH + 10, {"timestamp": _recent_utc(), "event_type": "flow"})
            assert len(medium_deep.encode("utf-8")) < MAX_RAW_PAYLOAD_BYTES
            env_med = _make_envelope(source_type, medium_deep)
            val_med = validate_ingestion_envelope(env_med)
            assert not val_med.valid
            assert val_med.disposition == IngestionDisposition.REJECTED
            assert any("nesting depth" in issue.message.lower() for issue in val_med.errors)

            ok_p, _, err_p = parser.parse(medium_deep, source_type)
            assert ok_p is False
            assert err_p and "nesting depth" in err_p.lower()

            # Case B: pathological 1200-level payload (< 64 KiB) hits CPython json RecursionError guard
            extreme_deep = _nested_json(1200, {"a": 1})
            assert len(extreme_deep.encode("utf-8")) < MAX_RAW_PAYLOAD_BYTES
            env_ext = _make_envelope(source_type, extreme_deep)
            val_ext = validate_ingestion_envelope(env_ext)
            assert not val_ext.valid
            assert val_ext.disposition == IngestionDisposition.REJECTED

            norm_res = normalizer.normalize_envelope(env_ext)
            assert norm_res.normalization_status == NormalizationStatusEnum.FAILED
            assert norm_res.event is None

    def test_defect1_deeply_nested_metadata_subobjects_rejected(self) -> None:
        """Deeply nested or NUL-containing metadata.geo / threat_intel / source_fields are rejected."""
        deep_obj: dict = {"leaf": "ok"}
        for _ in range(MAX_JSON_NESTING_DEPTH + 5):
            deep_obj = {"nested": deep_obj}

        meta = {
            "ingest_time": _recent_utc(),
            "pipeline_version": "0.2.0",
            "raw_hash": _sha256_prefixed("x"),
            "source_fields": deep_obj,
        }
        issues = validate_event_metadata(meta)
        assert any(i.field == "metadata.source_fields" and "depth" in i.message for i in issues)

        meta_nul = {
            "ingest_time": _recent_utc(),
            "pipeline_version": "0.2.0",
            "raw_hash": _sha256_prefixed("x"),
            "geo": {"country": "IN\x00"},
        }
        issues_nul = validate_event_metadata(meta_nul)
        assert any(i.field == "metadata.geo" and "NUL" in i.message for i in issues_nul)

        # Pathological 1200-level nesting (beyond CPython recursion limit) must never raise RecursionError
        extreme_meta: dict = {"leaf": "ok"}
        for _ in range(1200):
            extreme_meta = {"nested": extreme_meta}
        extreme_issues = validate_event_metadata(
            {
                "ingest_time": _recent_utc(),
                "pipeline_version": "0.2.0",
                "raw_hash": _sha256_prefixed("x"),
                "source_fields": extreme_meta,
            }
        )
        assert any(i.field == "metadata.source_fields" and "depth" in i.message for i in extreme_issues)

        # Unexpected top-level envelope keys (e.g. schema_version) must be rejected cleanly pre-parse
        with_extra = _make_envelope("suricata", '{"timestamp":"2026-03-15T10:00:00Z","event_type":"flow"}')
        with_extra["schema_version"] = "1.0"
        extra_res = validate_ingestion_envelope(with_extra)
        assert not extra_res.valid
        assert extra_res.disposition == IngestionDisposition.REJECTED
        assert any(i.field == "schema_version" for i in extra_res.errors)

    def test_defect2_normalized_event_metadata_validation_cannot_be_bypassed(self) -> None:
        """
        Pre-fix: omitting (ingest_time, pipeline_version, raw_hash) caused
        validate_normalized_event_semantics to skip validate_event_metadata entirely.
        """
        ev = _build_norm_event(source="auth", event_category="auth", event_type="auth.failure")
        ev["metadata"] = {
            "possible_duplicate": "not-a-bool",
            "hashes": {"sha256": 123},
            "source_fields": "not-a-dict",
            "pid": -10,
            "tags": ["safe", "bad\nline"],
        }
        disposition, errors = validate_normalized_event_semantics(ev)
        assert disposition == IngestionDisposition.REJECTED.value
        assert any("possible_duplicate" in e for e in errors)
        assert any("hashes" in e for e in errors)
        assert any("source_fields" in e for e in errors)
        assert any("pid" in e for e in errors)
        assert any("tags" in e for e in errors)

        # Minimal empty metadata still stays accepted cleanly if no malformed subkeys present
        ev_min = _build_norm_event()
        ev_min["metadata"] = {}
        disp_min, errs_min = validate_normalized_event_semantics(ev_min)
        assert disp_min == IngestionDisposition.ACCEPTED.value
        assert errs_min == []

    def test_defect3_zeek_domain_scoped_by_log_type_no_cross_contamination(self) -> None:
        """
        Pre-fix: _map_zeek merged `query or host or server_name`, leaking `host` into
        domain for `dns.log` (when query='-') and `conn.log`.
        """
        normalizer = DeterministicEventNormalizer()

        # dns.log TSV with query="-" and extra column "host"="evil.domain.invalid"
        dns_tsv = "\n".join(
            [
                "#separator \\x09",
                "#set_separator\t,",
                "#empty_field\t(empty)",
                "#unset_field\t-",
                "#path\tdns",
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\thost",
                "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring",
                "1710000000.123\tCDNS1\t10.0.0.15\t53531\t8.8.8.8\t53\tudp\t-\tevil.domain.invalid",
            ]
        )
        res_dns = normalizer.normalize_envelope(_make_envelope("zeek", dns_tsv))
        assert res_dns.normalization_status in (
            NormalizationStatusEnum.NORMALIZED,
            NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS,
        )
        assert res_dns.event is not None
        assert res_dns.event.event_type == "network.dns"
        assert res_dns.event.domain is None

        # conn.log JSON with unrelated `"host": "192.0.2.99"` must never promote into domain
        conn_json = (
            '{"ts":"' + _recent_utc(15) + '","log_type":"conn","id.orig_h":"10.0.0.1",'
            '"id.orig_p":50000,"id.resp_h":"192.0.2.99","id.resp_p":443,'
            '"proto":"tcp","conn_state":"SF","host":"192.0.2.99"}'
        )
        res_conn = normalizer.normalize_envelope(_make_envelope("zeek", conn_json))
        assert res_conn.event is not None
        assert res_conn.event.event_type == "network.connection"
        assert res_conn.event.domain is None

        # http.log JSON -> host IS mapped to domain; ssl.log JSON -> server_name IS mapped
        http_json = (
            '{"ts":"' + _recent_utc(15) + '","_path":"http","id.orig_h":"10.0.0.1",'
            '"id.orig_p":50001,"id.resp_h":"93.184.216.34","id.resp_p":80,'
            '"proto":"tcp","method":"GET","uri":"/login","host":"app.example.org"}'
        )
        res_http = normalizer.normalize_envelope(_make_envelope("zeek", http_json))
        assert res_http.event is not None and res_http.event.domain == "app.example.org"

        ssl_json = (
            '{"ts":"' + _recent_utc(15) + '","_path":"ssl","id.orig_h":"10.0.0.1",'
            '"id.orig_p":50002,"id.resp_h":"93.184.216.34","id.resp_p":443,'
            '"proto":"tcp","server_name":"TLS.Example.Org"}'
        )
        res_ssl = normalizer.normalize_envelope(_make_envelope("zeek", ssl_json))
        assert res_ssl.event is not None and res_ssl.event.domain == "tls.example.org"

    def test_defect4_sysmon_decoded_xml_commandline_and_protocol_warning_sanitized(self) -> None:
        """
        Pre-fix: XML entity `&#x0a;` / `&#x202e;` inside Sysmon CommandLine bypassed Stage 1
        and landed verbatim in NormalizedSecurityEvent.command_line; ANSI/CRLF protocol values
        landed raw inside warning messages.
        """
        normalizer = DeterministicEventNormalizer()

        sysmon_xml = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>1</EventID>
    <TimeCreated SystemTime="{_recent_utc(10)}" />
    <Computer>workstation-01</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c echo&#x0a;FAKE_LOG&#x202e;evil</Data>
    <Data Name="User">CORP\\alice</Data>
  </EventData>
</Event>"""
        res_sysmon = normalizer.normalize_envelope(_make_envelope("sysmon", sysmon_xml))
        assert res_sysmon.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
        assert res_sysmon.event is not None
        assert res_sysmon.event.command_line is None
        assert any("command_line" == w.field and "unsafe control characters" in w.message for w in res_sysmon.warnings)

        # Suricata unrecognized protocol containing ANSI escape + CRLF must not echo escape chars in warning
        evil_suricata = (
            '{"timestamp":"' + _recent_utc(12) + '","event_type":"flow",'
            '"src_ip":"10.0.0.5","dest_ip":"10.0.0.6","src_port":1234,"dest_port":443,'
            '"proto":"\\u001b[31mEVIL\\r\\nINJECTED"}'
        )
        res_suri = normalizer.normalize_envelope(_make_envelope("suricata", evil_suricata))
        assert res_suri.event is not None
        assert res_suri.event.protocol == ProtocolEnum.OTHER
        assert res_suri.warnings
        for w in res_suri.warnings:
            assert "\x1b" not in w.message
            assert "\r" not in w.message
            assert "\n" not in w.message
            assert "EVIL" not in w.message

    def test_defect5_engine_uuid_case_replay_and_contradictory_source_blocked(self) -> None:
        """
        Pre-fix: uppercase/lowercase UUID variants bypassed engine dedup and event_id == ingestion_id;
        contradictory source_type='zeek' + event_type='auth.failure' fired DET-AUTH-001.
        """
        engine = DeterministicDetectionEngine()
        base_ts = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        shared_ev = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

        # 4 genuine distinct auth failures + 1 uppercase-UUID replay = must NOT hit threshold 5
        events_replay = []
        for idx in range(4):
            events_replay.append(
                _build_norm_event(
                    event_id=shared_ev if idx == 0 else str(uuid.uuid4()),
                    timestamp=format_utc_timestamp(base_ts + timedelta(seconds=idx * 5)),
                    source="auth",
                    event_category="auth",
                    event_type="auth.failure",
                    source_ip="203.0.113.77",
                    user="admin",
                )
            )
        events_replay.append(
            _build_norm_event(
                event_id=shared_ev.upper(),
                timestamp=format_utc_timestamp(base_ts + timedelta(seconds=25)),
                source="auth",
                event_category="auth",
                event_type="auth.failure",
                source_ip="203.0.113.77",
                user="admin",
            )
        )
        out_replay = engine.evaluate_events(events_replay)
        assert out_replay.evaluated_events == 4
        assert out_replay.skipped_ineligible_events == 1
        assert out_replay.candidates == []

        # Same UUID in mixed case between event_id and ingestion_id rejected on Stage 4B and engine
        self_collision = _build_norm_event(
            event_id=shared_ev.lower(),
            ingestion_id=shared_ev.upper(),
            source="auth",
            event_category="auth",
            event_type="auth.failure",
            source_ip="203.0.113.78",
        )
        disp, errs = validate_normalized_event_semantics(self_collision)
        assert disp == IngestionDisposition.REJECTED.value
        assert any("distinct identifiers" in e for e in errs)
        assert engine.evaluate_events([self_collision]).evaluated_events == 0

        # Contradictory source='zeek' + category='auth' + event_type='auth.failure' must not fire DET-AUTH-001
        spoofed_zeek_auth = [
            _build_norm_event(
                timestamp=format_utc_timestamp(base_ts + timedelta(seconds=i * 3)),
                source="zeek",
                event_category="auth",
                event_type="auth.failure",
                source_ip="203.0.113.88",
                user="root",
            )
            for i in range(6)
        ]
        out_spoof = engine.evaluate_events(spoofed_zeek_auth)
        assert out_spoof.evaluated_events == 0
        assert out_spoof.skipped_ineligible_events == 6
        assert out_spoof.candidates == []


# ===========================================================================
# 2. Scope §1 — Adversarial Security Event Validation & Parsing
# ===========================================================================


class TestAdversarialEventValidationAndParsing:
    def test_envelope_missing_and_malformed_mandatory_fields(self) -> None:
        base = _make_envelope("auth", "2026-03-15T10:00:00Z ssh-01 sshd[10]: Failed password for root from 198.51.100.1 port 22 ssh2")
        for missing_key in ("ingestion_id", "sensor_id", "ingest_time", "raw_payload", "raw_hash"):
            bad = dict(base)
            bad[missing_key] = ""
            res = validate_ingestion_envelope(bad)
            assert not res.valid
            assert res.disposition == IngestionDisposition.REJECTED

        bad_src = dict(base, source_type="")
        res_src = validate_ingestion_envelope(bad_src)
        assert not res_src.valid
        assert res_src.disposition == IngestionDisposition.UNSUPPORTED

    def test_non_utc_and_invalid_timestamps_rejected(self) -> None:
        payload = '{"timestamp":"2026-03-15T10:00:00Z","event_type":"flow"}'
        for bad_ts in (
            "2026-03-15T10:00:00",  # naive
            "2026-03-15T10:00:00+05:30",  # non-UTC offset on envelope
            "2026-02-30T10:00:00Z",  # nonexistent date
            "not-a-timestamp",
        ):
            res = validate_ingestion_envelope(_make_envelope("suricata", payload, ingest_time=bad_ts))
            assert not res.valid
            assert any(i.category == ValidationErrorCategory.INVALID_TIMESTAMP for i in res.errors)

    def test_malformed_uuids_and_raw_hash_mismatch_rejected(self) -> None:
        payload = '{"timestamp":"2026-03-15T10:00:00Z","event_type":"flow"}'
        # UUIDv1 (not v4)
        v1 = "11111111-1111-1111-8111-111111111111"
        res_v1 = validate_ingestion_envelope(_make_envelope("suricata", payload, ingestion_id=v1))
        assert not res_v1.valid
        assert any(i.category == ValidationErrorCategory.INVALID_IDENTIFIER for i in res_v1.errors)

        # Tampered raw_hash
        res_hash = validate_ingestion_envelope(
            _make_envelope("suricata", payload, raw_hash="sha256:" + "0" * 64)
        )
        assert not res_hash.valid
        assert any(i.category == ValidationErrorCategory.HASH_MISMATCH for i in res_hash.errors)

    def test_unsupported_source_types_isolated_cleanly(self) -> None:
        normalizer = DeterministicEventNormalizer()
        for src in ("custom", "syslog_generic", "firewall", "unknown_vendor"):
            env = _make_envelope(src, "some raw telemetry line")
            val = validate_ingestion_envelope(env)
            assert not val.valid
            assert val.disposition == IngestionDisposition.UNSUPPORTED
            norm = normalizer.normalize_envelope(env)
            assert norm.normalization_status == NormalizationStatusEnum.UNSUPPORTED
            assert norm.event is None

    def test_oversized_payload_flagged_without_echoing_payload(self) -> None:
        secret_marker = "SECRET_LEAK_TOKEN_XYZ"
        oversized = '{"msg":"' + secret_marker + ("A" * (MAX_RAW_PAYLOAD_BYTES + 128)) + '"}'
        env = _make_envelope("suricata", oversized)
        val = validate_ingestion_envelope(env)
        assert val.valid
        assert val.raw_truncated is True
        assert val.disposition == IngestionDisposition.ACCEPTED_WITH_WARNINGS
        assert all(secret_marker not in i.message for i in val.errors + val.warnings)

    def test_rfc8259_non_standard_json_constants_and_xxe_rejected(self) -> None:
        parser = DeterministicSourceParser()
        for bad_json in (
            '{"timestamp":"2026-03-15T10:00:00Z","event_type":"flow","x":NaN}',
            '{"timestamp":"2026-03-15T10:00:00Z","event_type":"flow","x":Infinity}',
            '{"timestamp":"2026-03-15T10:00:00Z","event_type":"flow","x":-Infinity}',
            '["not-an-object"]',
        ):
            assert not validate_ingestion_envelope(_make_envelope("suricata", bad_json)).valid
            ok, _, _ = parser.parse(bad_json, "suricata")
            assert ok is False

        xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "pwn">]><Event><System><EventID>1</EventID></System></Event>'
        ok_xml, _, err_xml = parser.parse(xxe, "sysmon")
        assert ok_xml is False
        assert err_xml and "DOCTYPE" in err_xml

    def test_auth_adversarial_inputs_rejected_or_nulled_safely(self) -> None:
        parser = DeterministicSourceParser()
        normalizer = DeterministicEventNormalizer()

        # Non-ISO month-day syslog timestamp, multiline smuggling, invalid program
        for bad_auth in (
            "Mar 15 10:00:00 host-01 sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2",
            "2026-03-15T10:00:00Z host-01 sshd[1]: Failed password for root from 10.0.0.1\nAccepted password",
            "2026-03-15T10:00:00Z host-01 cron[1]: CMD (/usr/bin/backup)",
            "2026-03-15T10:00:00Z host-01 sshd[1]: Connection closed by 10.0.0.1 port 55555",  # non-auth SSH lifecycle
        ):
            ok, _, _ = parser.parse(bad_auth, "auth")
            assert ok is False

        # Out-of-range port & invalid IP inside otherwise well-formed sshd record -> cleanly nulled with warnings, never bogus int
        bad_port_ip_auth = "2026-03-15T10:00:00+05:30 edge-auth sshd[222]: Failed password for invalid user alice from 999.1.1.1 port 70000 ssh2"
        res = normalizer.normalize_envelope(_make_envelope("auth", bad_port_ip_auth))
        assert res.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
        assert res.event is not None
        assert res.event.timestamp == "2026-03-15T04:30:00.000Z"  # +05:30 converted accurately to UTC
        assert res.event.source_ip is None
        assert res.event.source_port is None
        assert res.event.user == "alice"
        assert res.event.event_type == "auth.failure"

    def test_zeek_tsv_adversarial_headers_and_timestamps(self) -> None:
        parser = DeterministicSourceParser()
        normalizer = DeterministicEventNormalizer()

        # Mismatched #fields vs #types count
        bad_header_count = "\n".join(
            [
                "#separator \\x09",
                "#fields\tts\tuid\tid.orig_h",
                "#types\ttime\tstring",
                "1710000000.0\tC1\t10.0.0.1",
            ]
        )
        ok, _, _ = parser.parse(bad_header_count, "zeek")
        assert ok is False

        # Negative epoch and NaN timestamp rejected without crash
        for bad_epoch in ("-1.0", "NaN", "inf", "999999999999999.0"):
            bad_conn = "\n".join(
                [
                    "#separator \\x09",
                    "#empty_field\t(empty)",
                    "#unset_field\t-",
                    "#path\tconn",
                    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state",
                    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring",
                    f"{bad_epoch}\tC2\t10.0.0.1\t50000\t10.0.0.2\t443\ttcp\tSF",
                ]
            )
            res = normalizer.normalize_envelope(_make_envelope("zeek", bad_conn))
            assert res.normalization_status == NormalizationStatusEnum.FAILED
            assert res.event is None


# ===========================================================================
# 3. Scope §2 — Normalization & Evidence Integrity
# ===========================================================================


class TestNormalizationAndEvidenceIntegrity:
    def test_raw_payload_and_raw_hash_preserved_byte_for_byte(self) -> None:
        raw_auth = "2026-03-15T12:00:00Z   edge-ssh   sshd[42]: Accepted publickey for ops_user from 2001:db8::10 port 51234 ssh2"
        expected_hash = _sha256_prefixed(raw_auth)
        res = DeterministicEventNormalizer().normalize_envelope(
            _make_envelope("auth", raw_auth, raw_hash=expected_hash)
        )
        assert res.event is not None
        assert res.event.raw_event == raw_auth
        assert res.event.metadata["raw_hash"] == expected_hash
        assert res.event.source_ip == "2001:db8::10"
        assert res.event.event_type == "auth.logon"

    def test_normalized_semantic_validator_rejects_contradictions(self) -> None:
        # Cross-source category mismatch (sysmon claiming auth.failure)
        bad_sysmon = _build_norm_event(source="sysmon", event_category="auth", event_type="auth.failure")
        disp, errs = validate_normalized_event_semantics(bad_sysmon)
        assert disp == IngestionDisposition.REJECTED.value
        assert errs

        # Prefix contradicts explicit category
        mismatch = _build_norm_event(source="suricata", event_category="network", event_type="alert.ids")
        disp2, _ = validate_normalized_event_semantics(mismatch)
        assert disp2 == IngestionDisposition.REJECTED.value

        # Bool masquerading as integer port/severity
        bool_sev = _build_norm_event(severity=True)  # type: ignore[arg-type]
        disp3, _ = validate_normalized_event_semantics(bool_sev)
        assert disp3 == IngestionDisposition.REJECTED.value


# ===========================================================================
# 4. Scope §3 — Adversarial Deterministic Detection Engine Testing
# ===========================================================================


class TestAdversarialDetectionEngine:
    def test_auth_threshold_and_exact_300s_window_boundaries(self) -> None:
        engine = DeterministicDetectionEngine()
        base = datetime(2026, 3, 15, 11, 0, 0, tzinfo=timezone.utc)

        # 4 failures -> strictly below threshold (0 candidates)
        four = [
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i * 10)),
                source_ip="198.51.100.20",
                user=f"user{i}",
            )
            for i in range(4)
        ]
        assert engine.evaluate_events(four, rule_ids=["DET-AUTH-001"]).candidates == []

        # 5 failures spanning exact 300.000s -> MUST trigger
        five_exact = [
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=s)),
                source_ip="198.51.100.21",
                user="target_user",
            )
            for s in (0, 60, 120, 180, 300)
        ]
        out_exact = engine.evaluate_events(five_exact, rule_ids=["DET-AUTH-001", "DET-AUTH-002"])
        assert {c.rule_id for c in out_exact.candidates} == {"DET-AUTH-001", "DET-AUTH-002"}

        # 5 failures spanning 300.001s (0ms and 300.001s at edges, others spread >300s) -> MUST NOT trigger
        five_over = [
            _build_norm_event(
                timestamp="2026-03-15T11:00:00.000Z",
                source_ip="198.51.100.22",
                user="target_over",
            ),
            _build_norm_event(
                timestamp="2026-03-15T11:01:00.000Z",
                source_ip="198.51.100.22",
                user="target_over",
            ),
            _build_norm_event(
                timestamp="2026-03-15T11:02:00.000Z",
                source_ip="198.51.100.22",
                user="target_over",
            ),
            _build_norm_event(
                timestamp="2026-03-15T11:03:00.000Z",
                source_ip="198.51.100.22",
                user="target_over",
            ),
            _build_norm_event(
                timestamp="2026-03-15T11:05:00.001Z",
                source_ip="198.51.100.22",
                user="target_over",
            ),
        ]
        out_over = engine.evaluate_events(five_over, rule_ids=["DET-AUTH-001", "DET-AUTH-002"])
        assert out_over.candidates == []

    def test_contradictory_auth_outcome_and_missing_grouping_fields_ignored(self) -> None:
        engine = DeterministicDetectionEngine()
        base = datetime(2026, 3, 15, 11, 10, 0, tzinfo=timezone.utc)

        mixed_contradictions = [
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i)),
                source="auth",
                event_category="auth",
                event_type="auth.failure",
                source_ip="198.51.100.99",
                user="ops",
                source_fields={"outcome": "success"},
            )
            for i in range(6)
        ] + [
            # Null/unset user & source_ip
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i)),
                source="auth",
                event_category="auth",
                event_type="auth.failure",
                source_ip=None,
                user="-",
            )
            for i in range(6)
        ]
        out = engine.evaluate_events(mixed_contradictions, rule_ids=["DET-AUTH-001", "DET-AUTH-002"])
        assert out.candidates == []

    def test_unsorted_timestamps_and_determinism_on_replay(self) -> None:
        engine = DeterministicDetectionEngine()
        offsets = [45, 5, 110, 0, 80]
        base = datetime(2026, 3, 15, 11, 20, 0, tzinfo=timezone.utc)
        unordered = [
            _build_norm_event(
                event_id=f"00000000-0000-4000-8000-00000000000{idx}",
                timestamp=format_utc_timestamp(base + timedelta(seconds=off)),
                source="zeek",
                event_category="network",
                event_type="network.connection",
                source_ip="10.1.1.5",
                destination_ip="2001:0db8::0042",
                destination_port=8443,
            )
            for idx, off in enumerate(offsets)
        ]
        out1 = engine.evaluate_events(unordered, rule_ids=["DET-NET-001"])
        out2 = engine.evaluate_events(list(reversed(unordered)), rule_ids=["DET-NET-001"])
        assert len(out1.candidates) == 1
        assert len(out2.candidates) == 1
        assert out1.candidates[0].dedup_key == out2.candidates[0].dedup_key
        assert out1.candidates[0].destination_ip == "2001:db8::42"
        assert out1.candidates[0].first_observed_timestamp == format_utc_timestamp(base)
        assert out1.candidates[0].last_observed_timestamp == format_utc_timestamp(base + timedelta(seconds=110))

    def test_dns_nxdomain_false_positive_guards_and_domain_detection(self) -> None:
        engine = DeterministicDetectionEngine()
        base = datetime(2026, 3, 15, 11, 30, 0, tzinfo=timezone.utc)

        # Benign domains and Sysmon EventID 22 NXDOMAIN must NOT trigger DET-DNS-001
        benign = [
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i * 2)),
                source="sysmon",
                event_category="network",
                event_type="network.dns",
                domain=f"sub{i}.google.com",
                source_fields={"EventID": "22", "rcode_name": "NXDOMAIN"},
            )
            for i in range(6)
        ] + [
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=30 + i)),
                source="zeek",
                event_category="network",
                event_type="network.dns",
                source_ip="10.0.0.50",
                domain=f"cdn-{i}.example.org",
                source_fields={"rcode_name": "NOERROR"},
            )
            for i in range(6)
        ]
        assert engine.evaluate_events(benign, rule_ids=["DET-DNS-001"]).candidates == []

        # Genuine Zeek NXDOMAIN burst from one client >= 5 distinct FQDNs MUST trigger
        nx_burst = [
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i * 5)),
                source="zeek",
                event_category="network",
                event_type="network.dns",
                source_ip="2001:0db8:0:0::9",
                domain=f"h{i}.example.net",
                source_fields={"rcode_name": "NXDOMAIN"},
            )
            for i in range(5)
        ]
        out_nx = engine.evaluate_events(nx_burst, rule_ids=["DET-DNS-001"])
        assert len(out_nx.candidates) == 1
        assert out_nx.candidates[0].source_ip == "2001:db8::9"
        assert out_nx.candidates[0].matched_event_count == 5

    def test_ineligible_records_skipped_and_failing_rule_isolated(self) -> None:
        registry: RuleRegistry = build_default_rule_registry()

        class ExplodingRule:
            definition = DetectionRuleDefinition(
                rule_id="DET-TEST-BOOM",
                rule_name="Exploding Test Rule",
                rule_type=DetectionRuleTypeEnum.SINGLE_EVENT,
                target_event_types=["auth.failure"],
                required_fields=["event_id"],
                matching_conditions="Deliberately fails for fault-isolation testing",
                description="Deliberately fails",
                severity=3,
            )

            def evaluate(self, events) -> list[DetectionCandidate]:
                raise RuntimeError("injected token=supersecretfailure\nnewline")

        registry.register(ExplodingRule())
        engine = DeterministicDetectionEngine(registry=registry)

        base = datetime(2026, 3, 15, 11, 40, 0, tzinfo=timezone.utc)
        batch = [
            # Ineligible records that MUST be skipped cleanly
            _build_norm_event(normalization_status="failed", source="auth", event_type="auth.failure", source_ip="1.2.3.4"),
            _build_norm_event(possible_duplicate=True, source="auth", event_type="auth.failure", source_ip="1.2.3.4"),
            _build_norm_event(source="custom", event_category="network", event_type="network.connection"),
        ] + [
            _build_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i * 3)),
                source="auth",
                event_category="auth",
                event_type="auth.failure",
                source_ip="198.51.100.123",
                user="ops",
            )
            for i in range(5)
        ]
        out = engine.evaluate_events(batch)
        assert out.skipped_ineligible_events == 3
        assert out.evaluated_events == 5
        assert {c.rule_id for c in out.candidates} == {"DET-AUTH-001", "DET-AUTH-002"}
        assert len(out.rule_errors) == 1
        assert out.rule_errors[0].rule_id == "DET-TEST-BOOM"
        assert "supersecretfailure" not in out.rule_errors[0].error
        assert "\n" not in out.rule_errors[0].error


# ===========================================================================
# 5. Scope §4 — Detection Lifecycle Policy & Integrity Regression
# ===========================================================================


class TestDetectionLifecycleSecurityRegression:
    def test_initial_status_and_strict_status_rejection(self) -> None:
        assert INITIAL_LIFECYCLE_STATUS == DetectionLifecycleStatusEnum.OPEN
        assert INITIAL_LIFECYCLE_STATUS.value == "open"
        for bad_status in ("new", "OPEN", "false-positive", "reopened", "", None, 123):
            with pytest.raises(UnknownLifecycleStatusError):
                parse_lifecycle_status(bad_status)

    def test_terminal_states_and_idempotency(self) -> None:
        # Terminal closed / false_positive reject all outward transitions
        for term in ("closed", "false_positive"):
            for target in ("open", "acknowledged", "closed", "false_positive"):
                if target == term:
                    with pytest.raises(RedundantLifecycleTransitionError):
                        validate_lifecycle_transition(term, target, allow_idempotent_noop=False)
                    noop = validate_lifecycle_transition(term, target, allow_idempotent_noop=True)
                    assert noop.changed is False
                    assert noop.should_record_history is False
                else:
                    with pytest.raises(UnsupportedLifecycleTransitionError):
                        validate_lifecycle_transition(term, target)

    def test_reason_bounds_and_actor_anti_spoofing(self) -> None:
        # Exactly 500 chars accepted; 501 or unsafe controls rejected
        ok_dec = validate_lifecycle_transition("open", "acknowledged", reason="a" * 500)
        assert ok_dec.reason == "a" * 500

        with pytest.raises(InvalidLifecycleReasonError):
            validate_lifecycle_transition("open", "acknowledged", reason="a" * 501)
        with pytest.raises(InvalidLifecycleReasonError):
            validate_lifecycle_transition("open", "acknowledged", reason="line1\nline2")
        with pytest.raises(InvalidLifecycleReasonError):
            validate_lifecycle_transition("open", "acknowledged", reason="bidi\u202espoof")

        # Actor spoof prevention
        with pytest.raises(InvalidLifecycleActorError):
            validate_lifecycle_transition("open", "acknowledged", actor="analyst-spoof", auth_verified=False)
        with pytest.raises(InvalidLifecycleActorError):
            validate_lifecycle_transition("open", "acknowledged", actor="anonymous", auth_verified=True)
        verified = validate_lifecycle_transition(
            "open", "acknowledged", actor="analyst-01", auth_verified=True
        )
        assert verified.actor_id == "analyst-01"

    def test_stale_expectation_evidence_immutability_and_history_chain(self) -> None:
        with pytest.raises(StaleLifecycleStateError):
            validate_lifecycle_transition(
                "acknowledged",
                "closed",
                expected_previous_status="open",
            )

        record = {
            "detection_id": "det-1",
            "dedup_key": "det:" + "a" * 64,
            "rule_id": "DET-AUTH-001",
            "rule_name": "Brute Force",
            "severity": 3,
            "detection_timestamp": "2026-03-15T10:00:00.000Z",
            "first_observed_timestamp": "2026-03-15T09:58:00.000Z",
            "last_observed_timestamp": "2026-03-15T10:00:00.000Z",
            "matched_event_count": 5,
            "matched_condition_summary": "5 auth failures",
            "evidence_event_ids": ["e1", "e2"],
            "evidence_refs": [{"event_id": "e1"}],
            "source_ip": "198.51.100.1",
            "destination_ip": None,
            "destination_port": None,
            "host": "bastion-01",
            "user_name": "root",
            "domain": None,
        }
        snap: DetectionImmutableSnapshot = capture_detection_snapshot(record)
        tampered = dict(record, evidence_event_ids=["e1", "e2", "e-injected"])
        with pytest.raises(DetectionImmutabilityViolationError):
            verify_detection_immutability(snap, tampered)

        # Broken/non-monotonic history chain rejected
        broken_chain = [
            {
                "detection_id": "det-1",
                "previous_status": "open",
                "new_status": "acknowledged",
                "changed_at": "2026-03-15T10:05:00Z",
            },
            {
                "detection_id": "det-1",
                "previous_status": "open",  # broken continuity (should be acknowledged)
                "new_status": "closed",
                "changed_at": "2026-03-15T10:06:00Z",
            },
        ]
        with pytest.raises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(broken_chain, detection_id="det-1", current_status="closed")

        non_monotonic = [
            {
                "detection_id": "det-1",
                "previous_status": "open",
                "new_status": "acknowledged",
                "changed_at": "2026-03-15T10:06:00Z",
            },
            {
                "detection_id": "det-1",
                "previous_status": "acknowledged",
                "new_status": "closed",
                "changed_at": "2026-03-15T10:05:00Z",
            },
        ]
        with pytest.raises(InvalidLifecycleHistoryError):
            validate_lifecycle_history_chain(non_monotonic, detection_id="det-1", current_status="closed")
