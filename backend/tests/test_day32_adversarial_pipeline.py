"""
AutoSOC Day 32 — Comprehensive Adversarial Pipeline & Stability Regression Suite.

Tests integrated Day 31/32 security hardening across:
  A. Adversarial JSON and metadata bounds (depth, node count, bytes, keys, lists,
     tags, hashes, non-finite numbers, type mismatches, Unicode/control chars,
     missing/contradictory provenance, pre-serialization short-circuiting).
  B. Supported parsers only (Suricata, Zeek JSON & conn.log/dns.log TSV, Sysmon XML,
     Linux sshd auth syslog) + isolation of unsupported sources (windows_event_log, auditd).
  C. Normalization & source/category/UUID integrity and evidence preservation.
  D. Deterministic detection regression across DET-AUTH-001, DET-AUTH-002,
     DET-DNS-001, and DET-NET-001 without modifying rule semantics or thresholds.
  E. Deterministic bounded resource & stability checks (>4300-digit integer DoS,
     250k-element metadata list DoS, 40k-node JSON payloads, deep XML/JSON traps).
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import time
import uuid

import pytest

from app.detection.engine import DeterministicDetectionEngine
from app.detection.rules import format_utc_timestamp
from app.events.normalizer import DeterministicEventNormalizer
from app.events.parser import DeterministicSourceParser
from app.events.schemas import (
    NormalizationStatusEnum,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    MAX_JSON_NESTING_DEPTH,
    MAX_JSON_NODES,
    MAX_METADATA_BYTES,
    MAX_METADATA_DEPTH,
    MAX_METADATA_HASHES,
    MAX_METADATA_KEY_LENGTH,
    MAX_METADATA_LIST_ITEMS,
    MAX_METADATA_NODES,
    MAX_METADATA_TAG_LENGTH,
    IngestionDisposition,
    ValidationErrorCategory,
    parse_bounded_json_dict,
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
    sensor_id: str = "sensor-day32-01",
    ingest_time: str | None = None,
    raw_hash: str | None = None,
    metadata: dict | None = None,
) -> dict:
    env: dict = {
        "ingestion_id": ingestion_id or str(uuid.uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time or _recent_utc(5),
        "raw_payload": raw_payload,
        "raw_hash": raw_hash if raw_hash is not None else _sha256_prefixed(raw_payload),
    }
    if metadata is not None:
        env["metadata"] = metadata
    return env


def _make_meta(**overrides) -> dict:
    base = {
        "ingest_time": _recent_utc(5),
        "pipeline_version": "0.2.0",
        "raw_hash": _sha256_prefixed("sample"),
    }
    base.update(overrides)
    return base


def _make_norm_event(**overrides) -> dict:
    event_id = overrides.pop("event_id", str(uuid.uuid4()))
    raw_event = overrides.pop("raw_event", "raw telemetry line")
    raw_hash = overrides.pop("raw_hash", _sha256_prefixed(raw_event + event_id))
    meta = overrides.pop(
        "metadata",
        {
            "ingest_time": _recent_utc(5),
            "pipeline_version": "0.2.0",
            "raw_hash": raw_hash,
            "source_fields": overrides.pop("source_fields", {}),
        },
    )
    ev = {
        "event_id": event_id,
        "ingestion_id": overrides.pop("ingestion_id", str(uuid.uuid4())),
        "timestamp": overrides.pop("timestamp", _recent_utc(20)),
        "source": overrides.pop("source", "auth"),
        "event_category": overrides.pop("event_category", "auth"),
        "event_type": overrides.pop("event_type", "auth.failure"),
        "host": overrides.pop("host", "bastion-32"),
        "severity": overrides.pop("severity", 2),
        "raw_event": raw_event,
        "user": None,
        "source_ip": None,
        "destination_ip": None,
        "source_port": None,
        "destination_port": None,
        "protocol": "tcp",
        "process": None,
        "file_hash": None,
        "domain": None,
        "command_line": None,
        "normalization_status": "normalized",
        "metadata": meta,
    }
    ev.update(overrides)
    return ev


def _wrap_dict_depth(depth: int, inner: dict) -> dict:
    cur = inner
    for _ in range(depth):
        cur = {"nested": cur}
    return cur


# ===========================================================================
# A. Adversarial JSON & Metadata Bounds
# ===========================================================================


class TestAdversarialJsonAndMetadataBounds:
    def test_json_nesting_exact_boundary_accepted_vs_exceeded(self) -> None:
        # Depth == MAX_JSON_NESTING_DEPTH (32) accepted (root dict at 1 .. leaf dict at 32)
        at_limit_obj = {"timestamp": _recent_utc(15), "event_type": "flow"}
        cur = at_limit_obj
        for _ in range(MAX_JSON_NESTING_DEPTH - 1):
            cur = {"a": {}} if cur is at_limit_obj else {"a": cur}
        # Build explicit exact depth = MAX_JSON_NESTING_DEPTH
        nested_ok = json.dumps(
            {
                "timestamp": _recent_utc(15),
                "event_type": "flow",
                "d": _wrap_dict_depth(MAX_JSON_NESTING_DEPTH - 2, {"leaf": 1}),
            }
        )
        ok_res = validate_ingestion_envelope(_make_envelope("suricata", nested_ok))
        assert ok_res.valid

        # Depth = MAX_JSON_NESTING_DEPTH + 1 rejected deterministically
        nested_over = ('{"n":' * (MAX_JSON_NESTING_DEPTH + 1)) + '{"leaf": 1}' + ("}" * (MAX_JSON_NESTING_DEPTH + 1))
        over_res = validate_ingestion_envelope(_make_envelope("suricata", nested_over))
        assert not over_res.valid
        assert over_res.disposition == IngestionDisposition.REJECTED
        assert any("nesting depth" in e.message.lower() for e in over_res.errors)

    def test_metadata_exact_depth_and_byte_key_list_tag_hash_limits(self) -> None:
        # Depth exactly within MAX_METADATA_DEPTH (6): root(0) -> source_fields(1) -> d2..d5 -> leaf scalar(6)
        ok_meta = _make_meta(source_fields=_wrap_dict_depth(3, {"leaf": "ok"}))
        assert validate_event_metadata(ok_meta) == []

        # Depth exceeding MAX_METADATA_DEPTH (6) fails BEFORE serialization
        deep_meta = _make_meta(source_fields=_wrap_dict_depth(5, {"leaf": "too_deep"}))
        deep_issues = validate_event_metadata(deep_meta)
        assert any(i.field == "metadata.source_fields" and "depth" in i.message for i in deep_issues)

        # Excessive key length (> MAX_METADATA_KEY_LENGTH)
        long_key_meta = _make_meta(source_fields={"k" * (MAX_METADATA_KEY_LENGTH + 1): "val"})
        assert validate_event_metadata(long_key_meta)

        # Oversized metadata string exceeding MAX_METADATA_BYTES
        huge_meta = _make_meta(source_fields={"blob": "A" * (MAX_METADATA_BYTES + 100)})
        assert any("serialized bytes" in i.message for i in validate_event_metadata(huge_meta))

        # List lengths & tag lengths exact boundary vs overflow
        assert validate_event_metadata(_make_meta(tags=["a" * MAX_METADATA_TAG_LENGTH] * MAX_METADATA_LIST_ITEMS)) == []
        assert validate_event_metadata(_make_meta(tags=["a"] * (MAX_METADATA_LIST_ITEMS + 1)))
        assert validate_event_metadata(_make_meta(mitre_techniques=["T" * (MAX_METADATA_TAG_LENGTH + 1)]))

        # Hashes count exact boundary vs overflow
        ok_hashes = {f"sha256_{i}": "a" * 64 for i in range(MAX_METADATA_HASHES)}
        assert validate_event_metadata(_make_meta(hashes=ok_hashes)) == []
        too_many_hashes = {f"sha256_{i}": "a" * 64 for i in range(MAX_METADATA_HASHES + 1)}
        assert validate_event_metadata(_make_meta(hashes=too_many_hashes))

    def test_non_finite_numbers_type_mismatches_and_conflicting_provenance(self) -> None:
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            issues = validate_event_metadata(_make_meta(source_fields={"metric": bad_float}))
            assert any(i.field == "metadata" for i in issues)

        # Type mismatches across booleans, ints, strings, lists, objects
        bad_types = _make_meta(
            raw_truncated="yes",
            possible_duplicate=1,
            pid=True,
            parent_pid=-1,
            tags="not-a-list",
            mitre_techniques=[123],
            geo=["not-a-dict"],
            threat_intel=42,
            source_fields="not-a-dict",
        )
        type_issues = validate_event_metadata(bad_types)
        fields = {i.field for i in type_issues}
        assert {
            "metadata.raw_truncated",
            "metadata.possible_duplicate",
            "metadata.pid",
            "metadata.parent_pid",
            "metadata.tags",
            "metadata.mitre_techniques",
            "metadata.geo",
            "metadata.threat_intel",
            "metadata.source_fields",
        }.issubset(fields)

        # Contradictory raw_hash inside envelope metadata rejected cleanly
        raw = '{"timestamp":"' + _recent_utc(15) + '","event_type":"flow"}'
        env_mismatch = _make_envelope(
            "suricata",
            raw,
            metadata=_make_meta(raw_hash="sha256:" + ("f" * 64)),
        )
        val_mismatch = validate_ingestion_envelope(env_mismatch)
        assert not val_mismatch.valid
        assert any(i.category == ValidationErrorCategory.HASH_MISMATCH for i in val_mismatch.errors)

        # Structural check blocks extra keys before deep payload parsing in envelope validation
        env_extra = _make_envelope("suricata", '{"bad":')
        env_extra["unexpected_field"] = True
        extra_res = validate_ingestion_envelope(env_extra)
        assert not extra_res.valid
        assert any(i.field == "unexpected_field" for i in extra_res.errors)

    def test_structural_metadata_bounds_enforced_via_normalized_event_path(self) -> None:
        """
        Even when provenance keys are omitted, validate_normalized_event_semantics
        must still enforce depth, byte limits, finite floats, and types.
        """
        deep_meta_ev = _make_norm_event(
            metadata={"source_fields": _wrap_dict_depth(1200, {"leaf": 1})}
        )
        disp_deep, errs_deep = validate_normalized_event_semantics(deep_meta_ev)
        assert disp_deep == IngestionDisposition.REJECTED.value
        assert any("depth" in e for e in errs_deep)

        nan_meta_ev = _make_norm_event(
            metadata={"source_fields": {"score": float("nan")}}
        )
        disp_nan, errs_nan = validate_normalized_event_semantics(nan_meta_ev)
        assert disp_nan == IngestionDisposition.REJECTED.value
        assert errs_nan


# ===========================================================================
# B. Supported Parsers Adversarial Regression (Suricata, Zeek, Sysmon, Auth)
# ===========================================================================


class TestParserAdversarialRegression:
    def test_suricata_malformed_types_and_domain_scoping(self) -> None:
        normalizer = DeterministicEventNormalizer()

        # Malformed JSON, non-object JSON, bool event_type, missing timestamp
        for bad_suri in (
            "{bad",
            "[1,2,3]",
            '{"timestamp":"' + _recent_utc(10) + '","event_type":true}',
            '{"event_type":"alert"}',
        ):
            res = normalizer.normalize_envelope(_make_envelope("suricata", bad_suri))
            assert res.normalization_status == NormalizationStatusEnum.FAILED
            assert res.event is None

        # Invalid IP & bool/float/overflow port + bool alert severity nulled with warnings;
        # unrelated dns sub-object inside `flow` event must NOT populate `domain`
        flow_poison = json.dumps(
            {
                "timestamp": _recent_utc(15),
                "event_type": "flow",
                "src_ip": "999.999.1.1",
                "dest_ip": ["bad"],
                "src_port": True,
                "dest_port": 70000,
                "dns": {"rrname": "injected.evil.invalid"},
            }
        )
        res_flow = normalizer.normalize_envelope(_make_envelope("suricata", flow_poison))
        assert res_flow.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
        assert res_flow.event is not None
        assert res_flow.event.source_ip is None
        assert res_flow.event.destination_ip is None
        assert res_flow.event.source_port is None
        assert res_flow.event.destination_port is None
        assert res_flow.event.domain is None

        # Alert event preserves sni/rrname/hostname extraction cleanly
        alert_tls = json.dumps(
            {
                "timestamp": _recent_utc(15),
                "event_type": "alert",
                "src_ip": "10.0.0.5",
                "dest_ip": "198.51.100.4",
                "alert": {"severity": True},
                "tls": {"sni": "C2.TEST.INVALID."},
            }
        )
        res_alert = normalizer.normalize_envelope(_make_envelope("suricata", alert_tls))
        assert res_alert.event is not None
        assert res_alert.event.severity == 1
        assert res_alert.event.metadata["source_severity"] is None
        assert res_alert.event.domain == "c2.test.invalid"

    def test_zeek_tsv_reserved_column_overwrite_and_oversized_integer_blocked(self) -> None:
        parser = DeterministicSourceParser()
        normalizer = DeterministicEventNormalizer()

        # Day 32 Defect #2: `#fields` declaring `log_type`, `log_format`, or `_path` must be rejected
        for reserved_col in ("log_type", "log_format", "_path"):
            spoofed_conn = "\n".join(
                [
                    "#separator \\x09",
                    "#empty_field\t(empty)",
                    "#unset_field\t-",
                    "#path\tconn",
                    f"#fields\tts\tuid\tid.orig_h\tid.resp_h\tproto\tconn_state\t{reserved_col}\thost",
                    "#types\ttime\tstring\taddr\taddr\tenum\tstring\tstring\tstring",
                    "1710000000.0\tC1\t10.0.0.1\t10.0.0.2\ttcp\tSF\thttp\tspoof.invalid",
                ]
            )
            ok, _, err = parser.parse(spoofed_conn, "zeek")
            assert ok is False
            assert err and "reserved internal field" in err.lower()
            res = normalizer.normalize_envelope(_make_envelope("zeek", spoofed_conn))
            assert res.normalization_status == NormalizationStatusEnum.FAILED
            assert res.event is None

        # Day 32 Defect #1: >4300-digit integer strings in Zeek TSV must fail safely, not raise ValueError
        huge_digits = "9" * 5000
        for field_name, type_spec in (
            ("id.orig_p", "port"),
            ("orig_bytes", "count"),
            ("extra_vec", "vector[int]"),
            ("extra_ports", "set[port]"),
        ):
            tsv = "\n".join(
                [
                    "#separator \\x09",
                    "#set_separator\t,",
                    "#empty_field\t(empty)",
                    "#unset_field\t-",
                    "#path\tconn",
                    f"#fields\tts\tuid\tid.orig_h\tproto\tconn_state\t{field_name}",
                    f"#types\ttime\tstring\taddr\tenum\tstring\t{type_spec}",
                    f"1710000000.0\tC2\t10.0.0.1\ttcp\tSF\t{huge_digits}",
                ]
            )
            res_int = normalizer.normalize_envelope(_make_envelope("zeek", tsv))
            assert res_int.normalization_status == NormalizationStatusEnum.FAILED
            assert res_int.event is None

        # Unsupported Zeek TSV #path isolated safely as UNSUPPORTED
        http_tsv = "\n".join(
            [
                "#separator \\x09",
                "#path\thttp",
                "#fields\tts\tuid\tid.orig_h\tmethod\turi\thost",
                "#types\ttime\tstring\taddr\tstring\tstring\tstring",
                "1710000000.0\tCH1\t10.0.0.1\tGET\t/index\texample.invalid",
            ]
        )
        res_http_tsv = normalizer.normalize_envelope(_make_envelope("zeek", http_tsv))
        assert res_http_tsv.normalization_status == NormalizationStatusEnum.UNSUPPORTED
        assert res_http_tsv.event is None

    def test_sysmon_oversized_eventid_malformed_xml_and_protocol_sanitization(self) -> None:
        parser = DeterministicSourceParser()
        normalizer = DeterministicEventNormalizer()

        # Day 32 Defect #1: >4300-digit <EventID> fails cleanly without Python ValueError crash
        huge_ev_xml = (
            "<Event><System><EventID>"
            + ("9" * 5000)
            + f"</EventID><TimeCreated SystemTime='{_recent_utc(10)}'/></System><EventData/></Event>"
        )
        res_huge_ev = normalizer.normalize_envelope(_make_envelope("sysmon", huge_ev_xml))
        assert res_huge_ev.normalization_status == NormalizationStatusEnum.FAILED
        assert res_huge_ev.event is None

        # Malformed / wrong root / missing System
        for bad_xml in (
            "<Event><System></Event>",
            "<WrongRoot><System><EventID>1</EventID></System></WrongRoot>",
            "<Event><EventData/></Event>",
        ):
            ok, _, _ = parser.parse(bad_xml, "sysmon")
            assert ok is False

        # Illegal XML 1.0 control ref &#x1b; rejected deterministically as malformed XML
        invalid_char_xml = f"<Event><System><EventID>1</EventID><TimeCreated SystemTime='{_recent_utc(10)}'/></System><EventData><Data Name='Protocol'>&#x1b;BAD</Data></EventData></Event>"
        assert normalizer.normalize_envelope(_make_envelope("sysmon", invalid_char_xml)).normalization_status == NormalizationStatusEnum.FAILED

        # Legal XML 1.0 control/Bidi entities decoded in Computer, CommandLine, Protocol are neutralized & sanitized
        hostile_sysmon = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>3</EventID>
    <TimeCreated SystemTime="{_recent_utc(10)}" />
    <Computer>win&#x202e;host</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\curl.exe</Data>
    <Data Name="CommandLine">curl.exe&#x0a;INJECTED</Data>
    <Data Name="Protocol">BAD&#x0a;PROTO</Data>
    <Data Name="DestinationIp">198.51.100.77</Data>
  </EventData>
</Event>"""
        res_hostile = normalizer.normalize_envelope(_make_envelope("sysmon", hostile_sysmon))
        assert res_hostile.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
        assert res_hostile.event is not None
        assert res_hostile.event.host == "sensor-day32-01"
        assert res_hostile.event.command_line is None
        assert res_hostile.event.protocol == ProtocolEnum.OTHER
        for w in res_hostile.warnings:
            assert "\n" not in w.message
            assert "\u202e" not in w.message
            assert "BAD" not in w.message

    def test_auth_oversized_pid_and_unsupported_sources_isolated(self) -> None:
        normalizer = DeterministicEventNormalizer()

        # Huge pid in sshd[9999...] does not crash normalizer; pid nulled cleanly
        huge_pid_auth = f"2026-12-03T11:59:00Z bastion-01 sshd[{'9'*5000}]: Failed password for ops from 198.51.100.2 port 22 ssh2"
        res_auth = normalizer.normalize_envelope(_make_envelope("auth", huge_pid_auth))
        assert res_auth.event is not None
        assert res_auth.event.metadata["pid"] is None

        # Explicitly unsupported sources never enter normalization or detection
        parser = DeterministicSourceParser()
        for unsupported_src in ("windows_event_log", "auditd", "osquery", "custom"):
            ok, _, _ = parser.parse("<Event/>", unsupported_src)
            assert ok is False
            env = _make_envelope(unsupported_src, "<Event/>")
            if unsupported_src == "custom":
                val = validate_ingestion_envelope(env)
                assert not val.valid
                assert val.disposition == IngestionDisposition.UNSUPPORTED
            norm = normalizer.normalize_envelope(env)
            assert norm.normalization_status == NormalizationStatusEnum.UNSUPPORTED
            assert norm.event is None


# ===========================================================================
# C & D. Normalization, Engine Integrity & Detection Rules Regression
# ===========================================================================


class TestNormalizationAndDetectionRegression:
    def test_all_four_detection_rules_thresholds_windows_and_replays(self) -> None:
        engine = DeterministicDetectionEngine()
        base = datetime(2026, 3, 15, 14, 0, 0, tzinfo=timezone.utc)

        shared_uuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        # Mixed-case UUID replay leaves only 4 unique auth failures -> zero DET-AUTH-001/002 hits
        four_plus_replay = [
            _make_norm_event(
                event_id=shared_uuid if i == 0 else str(uuid.uuid4()),
                timestamp=format_utc_timestamp(base + timedelta(seconds=i * 10)),
                source_ip="203.0.113.45",
                user="target_ops",
            )
            for i in range(4)
        ] + [
            _make_norm_event(
                event_id=shared_uuid.upper(),
                timestamp=format_utc_timestamp(base + timedelta(seconds=50)),
                source_ip="203.0.113.45",
                user="target_ops",
            )
        ]
        assert engine.evaluate_events(four_plus_replay, rule_ids=["DET-AUTH-001", "DET-AUTH-002"]).candidates == []

        # Boolean/malformed outcome in source_fields on auth.failure does not qualify
        bad_outcome_batch = [
            _make_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i * 5)),
                source_ip="203.0.113.46",
                user="target_ops_2",
                source_fields={"outcome": True},
            )
            for i in range(5)
        ]
        assert engine.evaluate_events(bad_outcome_batch, rule_ids=["DET-AUTH-001", "DET-AUTH-002"]).candidates == []

        # Genuine bursts for all 4 canonical rules
        valid_batch = (
            [
                _make_norm_event(
                    timestamp=format_utc_timestamp(base + timedelta(seconds=s)),
                    source="auth",
                    event_category="auth",
                    event_type="auth.failure",
                    source_ip="2001:0db8::0010",
                    user="CORP\\SecAdmin",
                    source_fields={"outcome": "failure"},
                )
                for s in (0, 60, 120, 180, 300)
            ]
            + [
                _make_norm_event(
                    timestamp=format_utc_timestamp(base + timedelta(seconds=i * 5)),
                    source="zeek",
                    event_category="network",
                    event_type="network.dns",
                    source_ip="10.10.0.5",
                    domain=f"nx{i}.example.net",
                    source_fields={"rcode_name": "NXDOMAIN"},
                )
                for i in range(5)
            ]
            + [
                _make_norm_event(
                    timestamp=format_utc_timestamp(base + timedelta(seconds=i * 10)),
                    source="suricata",
                    event_category="network",
                    event_type="network.connection",
                    source_ip="10.10.0.9",
                    destination_ip="198.51.100.200",
                    destination_port=4444,
                )
                for i in range(5)
            ]
        )
        out = engine.evaluate_events(valid_batch)
        assert {c.rule_id for c in out.candidates} == {
            "DET-AUTH-001",
            "DET-AUTH-002",
            "DET-DNS-001",
            "DET-NET-001",
        }
        # Verify canonical IPv6 & domain/backslash username normalization
        auth_ip_cand = next(c for c in out.candidates if c.rule_id == "DET-AUTH-001")
        assert auth_ip_cand.source_ip == "2001:db8::10"
        auth_user_cand = next(c for c in out.candidates if c.rule_id == "DET-AUTH-002")
        assert auth_user_cand.user == "secadmin"

        # Incompatible source/category pairs never enter rules
        spoofed = [
            _make_norm_event(
                timestamp=format_utc_timestamp(base + timedelta(seconds=i * 2)),
                source="sysmon",
                event_category="auth",
                event_type="auth.failure",
                source_ip="192.0.2.90",
            )
            for i in range(5)
        ]
        assert engine.evaluate_events(spoofed).evaluated_events == 0


# ===========================================================================
# E. Bounded Resource & Stability Checks
# ===========================================================================


class TestBoundedResourceAndStability:
    def test_large_in_memory_collections_and_huge_json_arrays_fail_fast(self) -> None:
        # 250k-item flat list inside metadata short-circuits via MAX_METADATA_NODES quickly
        t0 = time.perf_counter()
        issues = validate_event_metadata({"source_fields": {"arr": [1] * 250_000}})
        elapsed = time.perf_counter() - t0
        assert any("element count" in i.message for i in issues)
        assert len(issues) == 1
        assert MAX_METADATA_NODES == 8192
        assert elapsed < 0.25

        # > MAX_JSON_NODES JSON array rejected deterministically by parse_bounded_json_dict
        over_nodes_json = '{"x":[' + ",".join(["1"] * (MAX_JSON_NODES + 50)) + "]}"
        parsed, err = parse_bounded_json_dict(over_nodes_json)
        assert parsed is None
        assert err == "excessive_complexity"

        env_over = validate_ingestion_envelope(_make_envelope("zeek", over_nodes_json))
        assert not env_over.valid
        assert any("node count" in e.message for e in env_over.errors)
